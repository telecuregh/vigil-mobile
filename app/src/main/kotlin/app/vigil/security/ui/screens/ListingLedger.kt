@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.identity.*
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.*

private fun dayLabel(time: Long) = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(time))
private fun stamp(time: Long) = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(time))
private val observations = linkedMapOf(
    "requested" to "I submitted a request",
    "confirmed" to "I received confirmation",
    "absent" to "I checked and my details were gone",
    "visible" to "I can see my details",
    "unanswered" to "I have not received a reply",
    "refused" to "They declined my request",
    "followup" to "I sent a follow-up",
    "escalated" to "I escalated the request"
)

@Composable
internal fun ExposureLedger(focused: String, profileName: String, showAll: () -> Unit, onBroker: (String) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var registry by remember { mutableStateOf<BrokerRegistry?>(null) }
    var registryFailed by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        runCatching { withContext(Dispatchers.IO) {
            ctx.assets.open("brokers-2026.json").bufferedReader().use { BrokerRegistry(it.readText()) }
        } }.onSuccess { registry = it }.onFailure { registryFailed = true }
    }
    var investigating by remember { mutableStateOf(false) }
    var lookup by remember { mutableStateOf("") }
    val file = remember { ListingEvidence.file(ctx) }
    val breaches by IdentityStore.breaches.collectAsState()
    var rows by remember { mutableStateOf<List<Listing>?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf(false) }
    var editor by remember { mutableStateOf(false) }
    var address by remember { mutableStateOf("") }
    var types by remember { mutableStateOf(listOf<String>()) }
    var draft by remember { mutableStateOf<Listing?>(null) }
    var prompt by remember { mutableStateOf<Pair<Listing,String>?>(null) }
    var tracking by remember { mutableStateOf(false) }
    val requests by IdentityStore.brokerRemovals.collectAsState()
    var search by remember { mutableStateOf("") }
    val now = System.currentTimeMillis()
    LaunchedEffect(file) {
        runCatching { withContext(Dispatchers.IO) { ListingEvidence.read(file) } }
            .onSuccess { rows = it }.onFailure { error = true }
    }
    fun change(old: Listing?, make: () -> Listing?) {
        if (busy) return
        busy = true
        error = false
        scope.launch {
            try {
                rows = withContext(Dispatchers.IO) {
                    val next = make()
                    val updated = ListingEvidence.replace(file, old, next)
                    next?.followUpAt?.takeIf { it != old?.followUpAt }?.let {
                        DataBrokerRemoval.scheduleFollowUp(ctx, it)
                    }
                    updated
                }
                if (old == null) {
                    editor = false
                    address = ""
                    types = emptyList()
                    search = ""
                    tracking = false
                }
                if (rows.orEmpty().any { it.watching }) ListingWatchWorker.schedule(ctx)
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { error = true }
            finally { busy = false }
        }
    }
    val saved = rows.orEmpty()
    val compact = saved.any { it.url == focused }
    val reports = breaches.filterNot { it.dismissed }
    val results = saved.filter { (!tracking || it.tracked) &&
        (it.types + listOf(it.url,it.holder,it.broker?.name.orEmpty())).any { word -> word.contains(search.trim(),true) } }
        .sortedWith(compareByDescending<Listing> { it.url == focused }.thenByDescending { it.needsFollowUp(now) })
    val directoryRequests = DataBrokerRemoval.ALL_BROKERS.filter { broker ->
        val request = requests[broker.id]
        request != null && request.status != BrokerRemovalStatus.NOT_STARTED &&
            (broker.name.contains(search.trim(),true) || broker.website.contains(search.trim(),true))
    }
    Column(Modifier.fillMaxSize()) {
        if (busy || (rows == null && !error)) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (error) Text("Couldn’t update your records. Reopen this tab to retry.", Modifier.padding(12.dp), color = MaterialTheme.colorScheme.error)
        LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (!compact) item {
                Text("${saved.size} saved listings · ${saved.count { it.reviewDue(now) }} due for review", style = MaterialTheme.typography.titleMedium)
                Text("Confirmed listings stay on this phone.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button({ editor = !editor; if (editor) investigating = false }, enabled = rows != null && !busy) { Text(if (editor) "Cancel" else "Add listing") }
                    if (!editor) TextButton({ onBroker("") }) { Text("Browse directory") }
                    if (saved.any { it.watching }) TextButton({
                        scope.launch {
                            runCatching { withContext(Dispatchers.IO) { ListingEvidence.read(file) } }
                                .onSuccess { rows = it }.onFailure { error = true }
                        }
                    }, enabled = !busy) { Text("Refresh") }
                }
            }
            if (!compact && !editor) item {
                FilterChip(tracking, { tracking = !tracking; search = "" }, { Text(if (tracking) "Show all listings" else "Track removal requests") })
                if (tracking) Text("Follow-ups appear first. The 30-day reminder is a review date, not a legal deadline. A directory request alone does not prove that a company has your data.", style = MaterialTheme.typography.bodySmall)
            }
            if (!compact && !editor) item {
                TextButton({ investigating = !investigating }) { Text(if (investigating) "Close registry" else "Investigate a company or website") }
                if (registryFailed) Text("Registry unavailable. Reopen this tab to retry.")
                if (investigating) {
                    Text("Search the 2026 California Data Broker Registry on this device. A match identifies a registration, not proof that the company has your information.",style = MaterialTheme.typography.bodySmall)
                    OutlinedTextField(lookup,{ lookup = it.take(150) },Modifier.fillMaxWidth(),singleLine = true,label = { Text("Business name, domain or broker ID") })
                    TextButton({
                        runCatching { ctx.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW,android.net.Uri.parse("https://www.cppa.ca.gov/data_broker_registry/"))) }
                            .onFailure { android.widget.Toast.makeText(ctx,tr("No browser available"),android.widget.Toast.LENGTH_SHORT).show() }
                    }) { Text("Check the official registry") }
                }
            }
            if (investigating && lookup.isNotBlank() && registry != null) {
                val matches = registry?.search(lookup).orEmpty()
                item { Text("${matches.size} registrations found") }
                items(matches) { RegistryContact(it) }
            }
            if (editor) item {
                val url = Listing.normalize(address)
                val duplicate = saved.any { it.url == url }
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(address, { address = it.take(1025) }, Modifier.fillMaxWidth(), singleLine = true,
                        label = { Text("Website or public listing URL") },
                        isError = duplicate || (address.isNotBlank() && url == null),
                        supportingText = { Text(when {
                            duplicate -> "Already saved. Expand the listing to update it."
                            address.isNotBlank() && url == null -> "Use a public HTTPS address without a query or fragment."
                            else -> "Never paste sign-in links or private access codes."
                        }) })
                    Text("What was visible?", style = MaterialTheme.typography.titleSmall)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Listing.categories.forEach { type ->
                            FilterChip(type in types, { types = if (type in types) types - type else types + type }, { Text(type) })
                        }
                    }
                    Button({
                        val entry = Listing(requireNotNull(url),types,System.currentTimeMillis())
                        change(null) { entry }
                    }, enabled = !busy && url != null && !duplicate && types.isNotEmpty()) { Text("Save on this device") }
                }
            }
            if (!compact && (saved.size > 3 || tracking || search.isNotEmpty())) item {
                OutlinedTextField(search, { search = it }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Search by site, holder or data type") })
                if (results.isEmpty()) Text("No matching listings")
            }
            items(if (compact) results.take(1) else results, key = { it.url }) { row ->
                var expanded by remember { mutableStateOf(false) }
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(raw(row.broker?.name ?: row.host), style = MaterialTheme.typography.titleMedium)
                        Text(row.types.joinToString(" · ") { tr(it) }, style = MaterialTheme.typography.bodyMedium)
                        val matches = registry?.lookup(row.host).orEmpty()
                        Text(row.status(now), style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
                        if (row.tracked || tracking) {
                            row.requestAt?.let { Text("Requested ${dayLabel(it)}", style = MaterialTheme.typography.bodySmall) }
                            Text(row.nextStep(now), style = MaterialTheme.typography.bodyMedium)
                        }
                        val due = row.needsFollowUp(now)
                        row.followUpAt?.takeIf { !due }?.let {
                            Text("Follow up on ${dayLabel(it)}", style = MaterialTheme.typography.bodySmall)
                        }
                        val broker = row.broker
                        if (broker != null && ((!row.tracked && row.lastAction?.kind != "absent") || due)) {
                            Button({
                                if (broker.optOutMethod == OptOutMethod.EMAIL) draft = row
                                else openListing(ctx, broker.optOutUrl)
                            }, Modifier.fillMaxWidth()) { Text(if (due) "Follow up" else "Request removal") }
                            TextButton({
                                change(row) { row.record(if (due) "followup" else "requested", System.currentTimeMillis()) }
                            }, enabled = !busy) { Text(if (due) "I sent a follow-up" else "I submitted a request") }
                        }
                        var manualCheck by remember(row) { mutableStateOf(row.inconclusive) }
                        OutlinedButton({
                            manualCheck = true
                            openListing(ctx, row.url)
                        }) { Text(if (row.inconclusive) "Finish in browser" else "Open listing") }
                        if (manualCheck) {
                            Text("After checking the page, what did you see?", style = MaterialTheme.typography.bodySmall)
                            listOf("visible", "absent").forEach { kind ->
                                TextButton({ change(row) { row.record(kind, System.currentTimeMillis()) } }, enabled = !busy) {
                                    Text(observations.getValue(kind))
                                }
                            }
                            TextButton({ manualCheck = false }) { Text("Still blocked") }
                        }
                        if (expanded) Text(raw(stamp(row.history.lastOrNull()?.at ?: row.seenAt)), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (row.watching) Text("Automatic checks on · deletion unverified", style = MaterialTheme.typography.bodySmall)
                        if (row.reviewDue(now)) Text("Review due", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.tertiary)
                        TextButton({ expanded = !expanded }) { Text(if (expanded) "Hide details" else "Evidence and actions") }
                        if (expanded) {
                            Text(raw(row.url))
                            if (matches.isNotEmpty()) Text(raw("Registered for this domain · " + matches.joinToString { it.name }),style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text("Check the original page and search the site again. A missing page can’t prove deletion from private records.", style = MaterialTheme.typography.bodySmall)
                            if (row.checkable) Button({ prompt = row to "check" }, enabled = !busy) { Text("Check public page") }
                            if (row.canWatch) {
                                OutlinedButton({
                                    if (row.watching) change(row) { row.copy(watching = false) }
                                    else prompt = row to "watch"
                                }, enabled = !busy) { Text(if (row.watching) "Stop automatic checks" else "Monitor this page") }
                            }
                            row.broker?.let { broker -> TextButton({ onBroker(broker.name) }) { Text("View broker options") } }
                            HorizontalDivider()
                            var recording by remember { mutableStateOf(false) }
                            var contacts by remember { mutableStateOf(false) }
                            OutlinedButton({ recording = !recording }, Modifier.fillMaxWidth(), enabled = !busy) {
                                Text(if (recording) "Close progress options" else "Record progress")
                            }
                            if (recording) {
                                observations.forEach { (kind,label) ->
                                    TextButton({ change(row) { row.record(kind,System.currentTimeMillis()) } }, enabled = !busy) { Text(label) }
                                }
                            }
                            TextButton({ contacts = !contacts }) {
                                Text(if (contacts) "Hide contacts and details" else "Contacts and listing details")
                            }
                            if (contacts) {
                                if (matches.isNotEmpty()) {
                                    Text("These businesses listed this domain. Ask for a copy of your data, its source and who received it. Registration alone cannot prove possession.",style = MaterialTheme.typography.bodySmall)
                                    matches.forEach { RegistryContact(it) }
                                } else if (registry != null) Text("No exact registry match. Check the site's privacy notice for the controller or privacy contact.",style = MaterialTheme.typography.bodySmall)
                                row.broker?.let { BrokerContact(it) }
                                var editing by remember(row) { mutableStateOf(false) }
                                var holder by remember(row) { mutableStateOf(row.holder) }
                                var contact by remember(row) { mutableStateOf(row.contact) }
                                if (row.holder.isNotBlank() || row.contact.isNotBlank()) {
                                    Text("Your contact record", style = MaterialTheme.typography.titleSmall)
                                    Text(raw(listOf(row.holder,row.contact).filter { it.isNotBlank() }.joinToString(" · ")))
                                }
                                TextButton({ editing = !editing }) { Text(if (editing) "Cancel editing" else "Record holder or contact") }
                                if (editing) {
                                    Text("Use only documented details from the site or a reply. Leave unknown fields blank.", style = MaterialTheme.typography.bodySmall)
                                    OutlinedTextField(holder,{ holder = it.filterNot(Char::isISOControl).take(120) }, Modifier.fillMaxWidth(), singleLine=true, label={ Text("Company or person") })
                                    OutlinedTextField(contact,{ contact = it.filterNot(Char::isISOControl).take(320) }, Modifier.fillMaxWidth(), label={ Text("Public contact, source or case reference") })
                                    Button({
                                        val next = row.copy(holder=holder.trim(),contact=contact.trim())
                                        editing = false
                                        change(row) { next }
                                    }, enabled = !busy) { Text("Save contact") }
                                }
                                var editTypes by remember(row) { mutableStateOf(false) }
                                var selected by remember(row) { mutableStateOf(row.types) }
                                TextButton({ editTypes = !editTypes }) { Text(if (editTypes) "Cancel changes" else "Edit data types") }
                                if (editTypes) {
                                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Listing.categories.forEach { type ->
                                            FilterChip(type in selected, { selected = if (type in selected) selected - type else selected + type }, { Text(type) })
                                        }
                                    }
                                    Button({
                                        val updated = row.copy(types = selected)
                                        change(row) { updated }
                                    }, enabled = !busy && selected.isNotEmpty() && selected != row.types) { Text("Save data types") }
                                }
                            }
                            HorizontalDivider()
                            var allEvidence by remember { mutableStateOf(false) }
                            Text("Recent evidence", style = MaterialTheme.typography.titleSmall)
                            val events = row.history.asReversed()
                            (if (allEvidence) events else events.take(3)).forEach { obs ->
                                val label = observations[obs.kind] ?: if (obs.code > 0) "ShieldLark · HTTP ${obs.code}" else "ShieldLark · no response"
                                Text(raw("${stamp(obs.at)} · $label"), style = MaterialTheme.typography.bodySmall)
                            }
                            if (allEvidence || events.size <= 3) Text(raw("${stamp(row.seenAt)} · You saved this listing"), style = MaterialTheme.typography.bodySmall)
                            if (events.size > 3) TextButton({ allEvidence = !allEvidence }) {
                                Text(if (allEvidence) "Show recent only" else "Show full history")
                            }
                            TextButton({ prompt = row to "delete" }, enabled = !busy) { Text("Delete local record", color = MaterialTheme.colorScheme.error) }
                        }
                    }
                }
            }
            if (compact) item { TextButton(showAll) { Text("Show all listings") } }
            if (tracking && directoryRequests.isNotEmpty()) item {
                Text("Broker directory requests", style = MaterialTheme.typography.titleMedium)
                Text("These statuses are recorded separately from individual pages.", style = MaterialTheme.typography.bodySmall)
            }
            if (tracking) items(directoryRequests.sortedByDescending { DataBrokerRemoval.due(requests[it.id],now) }) { broker ->
                val record = requests.getValue(broker.id)
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp),verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        BrokerContact(broker)
                        registry?.lookup(broker.website)?.forEach { RegistryContact(it) }
                        Text(record.status.label)
                        if (record.requestedAt > 0) Text(raw("Requested ${stamp(record.requestedAt)} · ${((now-record.requestedAt)/Listing.DAY).coerceAtLeast(0)} days ago"))
                        if (DataBrokerRemoval.due(record,now)) Text("Follow up with the published contact")
                        TextButton({ onBroker(broker.name) }) { Text("View broker options") }
                    }
                }
            }
            if (!compact && !tracking && reports.isNotEmpty()) item {
                Text("Past breach reports", style = MaterialTheme.typography.titleMedium)
                Text("These reports describe past incidents. They don’t establish that your details are visible today.")
            }
            if (!compact && !tracking) items(reports) { report ->
                Text(raw(listOf(report.breachName,report.breachDomain,report.breachDate,report.exposedDataTypes.joinToString()).filter { it.isNotBlank() }.joinToString(" · ")))
            }
        }
    }
    draft?.let { ListingEmailDraft(it, profileName) { draft = null } }
    prompt?.let { (row,action) ->
        val check = action == "check"
        val watch = action == "watch"
        AlertDialog(onDismissRequest = { prompt = null },
            title = { Text(if (watch) "Monitor this public listing?" else if (check) "Check this link once?" else "Delete local evidence?") },
            text = { Text(if (watch) "ShieldLark will send this full URL and your IP address to ${row.host} about once a day, even when the app is closed. Only monitor public profile pages. Changes in availability can trigger alerts. This cannot confirm deletion. Stop anytime here."
                else if (check) "${row.host} will receive the full saved URL and your IP address. ShieldLark records the response code only. This checks availability, not whether the page contains your details."
                else "This permanently deletes this listing and its evidence from ShieldLark. The website is unchanged.") },
            confirmButton = { TextButton({
                prompt = null
                change(row) {
                    if (watch) row.copy(watching = true) else if (!check) null else {
                        val code = runCatching { ListingEvidence.check(row) }.getOrDefault(0)
                        row.record("check",System.currentTimeMillis(),code)
                    }
                }
            }) { Text(if (watch) "Start monitoring" else if (check) "Check once" else "Delete") } },
            dismissButton = { TextButton({ prompt = null }) { Text("Cancel") } })
    }
}

@Composable
private fun BrokerContact(broker: DataBroker) {
    Text(raw(broker.name),style = MaterialTheme.typography.titleMedium)
    Text(raw(broker.description),style = MaterialTheme.typography.bodySmall)
    Text(raw(broker.removalEmail.ifBlank { broker.optOutUrl }),color = MaterialTheme.colorScheme.primary)
    Text(raw(broker.source),style = MaterialTheme.typography.bodySmall)
}

@Composable
internal fun RegistryContact(record: Registration) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp),verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(raw(record.name),style = MaterialTheme.typography.titleSmall)
            if (record.alias.isNotBlank()) Text(raw("Also registered as ${record.alias}"))
            Text(raw(record.hosts.joinToString(" · ")),style = MaterialTheme.typography.bodySmall)
            androidx.compose.foundation.text.selection.SelectionContainer {
                Text(raw(listOf(record.email,record.notice).filter { it.isNotBlank() }.joinToString("\n")))
            }
            Text(raw("California Data Broker Registry · 2026 · ID ${record.id}"),style = MaterialTheme.typography.bodySmall)
            Text("Verify the contact before sharing personal details.",style = MaterialTheme.typography.bodySmall)
        }
    }
}
