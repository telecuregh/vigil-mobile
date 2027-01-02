@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.identity.*
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.announced
import kotlinx.coroutines.*

/** The profile is held only while this screen is open. Never put it into saved instance state. */
@Composable
internal fun BrokerWorkspace(
    identities: List<MonitoredIdentity> = emptyList(),
    startInTracker: Boolean = false,
    search: suspend (BrokerProfile, Boolean) -> DiscoveryResult = BrokerSearch::run,
    indexAvailable: suspend () -> Boolean = BrokerSearch::hasIndex,
) {
    val records by IdentityStore.brokerRemovals.collectAsState()
    var profile by remember { mutableStateOf(BrokerProfile()) }
    var result by remember { mutableStateOf<DiscoveryResult?>(null) }
    var tab by remember { mutableIntStateOf(if (startInTracker) 1 else 0) }
    var lookup by remember { mutableStateOf("") }
    var focused by remember { mutableStateOf("") }

    Column(Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = tab) {
            listOf("Find my info", "Tracker", "Directory").forEachIndexed { index, label ->
                Tab(tab == index, {
                    tab = index
                    focused = ""
                    lookup = ""
                }, text = { Text(label) })
            }
        }
        when (tab) {
            0 -> FindMyInfo(profile, result, search, indexAvailable,
                onEdit = { profile = it; result = null },
                onResult = { result = it },
                onTracked = { focused = it; tab = 1 },
                onBroker = { lookup = it; tab = 2 })
            1 -> key(focused) { ExposureLedger(focused, profile.name, { focused = "" }) { lookup = it; tab = 2 } }
            2 -> IdentityDataBrokersTab(records, DataBrokerRemoval.ALL_BROKERS, identities, lookup, profile.name)
        }
    }
}

@Composable
private fun ProfileField(label: String, value: String, modifier: Modifier = Modifier.fillMaxWidth(),
                         keyboard: KeyboardType = KeyboardType.Text, max: Int = 100, update: (String) -> Unit) {
    OutlinedTextField(value, { update(it.filterNot(Char::isISOControl).take(max)) }, modifier,
        label = { Text(label) }, singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = keyboard, autoCorrectEnabled = false))
}

internal fun openListing(ctx: Context, url: String) {
    if (!ctx.safeStart(Intent(Intent.ACTION_VIEW, Uri.parse(url))))
        Toast.makeText(ctx, tr("No browser available to open this"), Toast.LENGTH_SHORT).show()
}

/** Address comes from the built-in directory. The search email is never copied into a draft. */
@Composable
internal fun ListingEmailDraft(row: Listing, initialName: String, dismiss: () -> Unit) {
    val broker = row.broker ?: return
    val ctx = LocalContext.current
    var name by remember { mutableStateOf(initialName) }
    var email by remember { mutableStateOf("") }
    var failed by remember { mutableStateOf(false) }
    val valid = name.isNotBlank() && email.isNotBlank() && BrokerProfile(name = name, email = email).canSearch
    AlertDialog(onDismissRequest = dismiss, title = { Text("Review removal email") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(raw(broker.name), fontWeight = FontWeight.Bold)
                Text(raw(broker.removalEmail))
                ProfileField("Full name", name) { name = it }
                ProfileField("Email for removal requests", email, keyboard = KeyboardType.Email, max = 254) { email = it }
                Text("Your email app will receive these details and the listing link. Review before sending.",
                    style = MaterialTheme.typography.bodySmall)
                if (failed) Text("No email app available", color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = {
            Button({
                val draft = DataBrokerRemoval.requestRemoval(broker, email.trim(), name.trim())
                val body = draft.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
                val prior = row.requestAt?.let { java.text.DateFormat.getDateInstance().format(java.util.Date(it)) }
                val extra = if (prior != null) "I am following up on my removal request from $prior.\n\n" else ""
                draft.putExtra(Intent.EXTRA_TEXT, extra + body + "\n\nPublic listing: " + row.url)
                if (ctx.safeStart(draft)) dismiss() else failed = true
            }, enabled = valid) { Text("Compose opt-out email") }
        }, dismissButton = { TextButton(dismiss) { Text("Cancel") } })
}

/** The same source text stays visible at both review steps, including names inside the excerpt. */
@Composable
private fun ListingPreview(match: BrokerMatch) {
    val preview = match.preview
    Surface(shape = MaterialTheme.shapes.medium, color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            if (preview == null) {
                Text("No preview for this link. Check the listing before confirming.", style = MaterialTheme.typography.bodySmall)
                Text(raw(match.url), style = MaterialTheme.typography.bodyMedium)
            } else {
                Text("Public search preview", style = MaterialTheme.typography.labelMedium)
                if (preview.title.isNotBlank()) Text(raw(preview.title), style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold)
                if (preview.excerpt.isNotBlank()) Text(raw(preview.excerpt), style = MaterialTheme.typography.bodyMedium)
                if (preview.excerpt.isBlank()) Text("Only the title was available.", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun FindMyInfo(
    profile: BrokerProfile, result: DiscoveryResult?,
    search: suspend (BrokerProfile, Boolean) -> DiscoveryResult, indexAvailable: suspend () -> Boolean,
    onEdit: (BrokerProfile) -> Unit, onResult: (DiscoveryResult) -> Unit, onTracked: (String) -> Unit, onBroker: (String) -> Unit,
) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var more by remember { mutableStateOf(profile.email.isNotBlank() || profile.phone.isNotBlank()) }
    var error by remember { mutableStateOf<String?>(null) }
    var consent by remember { mutableStateOf(false) }
    var useIndex by remember { mutableStateOf(false) }
    var running by remember { mutableStateOf<Job?>(null) }
    var confirming by remember { mutableStateOf<BrokerMatch?>(null) }
    var saving by remember { mutableStateOf(false) }
    fun edit(next: BrokerProfile) {
        error = null
        onEdit(next)
    }

    if (consent) {
        AlertDialog(onDismissRequest = { consent = false }, title = { Text("Search for my information") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(if (useIndex) "ShieldLark will send these search terms to Brave Search through its server."
                         else "Your phone will send these search terms to DuckDuckGo.")
                    Text(raw(profile.terms().joinToString(" · ")), fontWeight = FontWeight.SemiBold)
                    Text("Age, phone and email stay on your phone. Only search for yourself.")
                }
            },
            confirmButton = {
                Button({
                    consent = false
                    val input = profile
                    running = scope.launch(start = CoroutineStart.LAZY) {
                        try {
                            val response = search(input, useIndex)
                            ensureActive()
                            onResult(response)
                        } catch (e: CancellationException) { throw e }
                        catch (_: Exception) { onResult(DiscoveryResult(emptyList(), true)) }
                        finally { running = null }
                    }
                    running?.start()
                }) { Text("Search now") }
            },
            dismissButton = { TextButton({ consent = false }) { Text("Cancel") } })
    }

    confirming?.let { match ->
        var types by remember(match.url) { mutableStateOf(match.fields) }
        AlertDialog(onDismissRequest = { if (!saving) confirming = null }, title = { Text("Review listing") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(raw(match.broker.name), fontWeight = FontWeight.Bold)
                    ListingPreview(match)
                    TextButton({ openListing(ctx, match.url) }) { Text("Open listing") }
                    Text("If this is you, select the details you saw. ShieldLark won’t save the preview.")
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Listing.categories.forEach { label ->
                            FilterChip(label in types, {
                                types = if (label in types) types - label else types + label
                            }, label = { Text(label) })
                        }
                    }
                }
            },
            confirmButton = {
                Button(enabled = !saving && types.isNotEmpty(), onClick = {
                    saving = true
                    val selected = types
                    scope.launch {
                        try {
                            withContext(Dispatchers.IO) {
                                val file = ListingEvidence.file(ctx)
                                val existing = ListingEvidence.read(file).firstOrNull { it.url == match.url }
                                val now = System.currentTimeMillis()
                                // Re-importing a pending listing must not erase a follow-up date.
                                val next = when {
                                    existing == null -> match.confirmed(selected, now)
                                    existing.followUpAt != null -> existing.copy(types = selected)
                                    else -> existing.copy(types = selected).record("visible", now)
                                }
                                ListingEvidence.replace(file, existing, next)
                            }
                            confirming = null
                            onTracked(match.url)
                        } catch (e: CancellationException) { throw e }
                        catch (_: Exception) {
                            confirming = null
                            error = "Couldn’t save the listing. Try again."
                        } finally { saving = false }
                    }
                }) { Text("Confirm and track") }
            }, dismissButton = { TextButton({ confirming = null }, enabled = !saving) { Text("Cancel") } })
    }

    key(result, running != null) {
        LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (running == null) item { LocalBrokerLeads(onBroker) }
            if (running != null) item {
                SectionCard("Checking public results") {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    TextButton({ running?.cancel() }) { Text("Cancel") }
                }
            } else if (result == null) {
                item {
                    SectionCard("Find my listings") {
                        Text("Start with a full name or a street address and city.", style = MaterialTheme.typography.bodySmall)
                        ProfileField("Full name", profile.name) { edit(profile.copy(name = it)) }
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            ProfileField("Age", profile.age, Modifier.weight(0.32f), KeyboardType.Number, 3) {
                                edit(profile.copy(age = it.filter(Char::isDigit)))
                            }
                            ProfileField("City", profile.city, Modifier.weight(0.68f)) { edit(profile.copy(city = it)) }
                        }
                        ProfileField("State or region", profile.region) { edit(profile.copy(region = it)) }
                        ProfileField("Street address", profile.street) { edit(profile.copy(street = it)) }
                        TextButton({ more = !more }) { Text(if (more) "Hide phone and email" else "Add phone or email") }
                        if (more) {
                            ProfileField("Phone number", profile.phone, keyboard = KeyboardType.Phone, max = 26) { edit(profile.copy(phone = it)) }
                            ProfileField("Email address", profile.email, keyboard = KeyboardType.Email, max = 254) { edit(profile.copy(email = it)) }
                        }
                        error?.let { Text(it, Modifier.announced(), color = MaterialTheme.colorScheme.error) }
                        Button(modifier = Modifier.fillMaxWidth(), onClick = {
                            error = profile.problem()
                            if (error == null) {
                                running = scope.launch(start = CoroutineStart.LAZY) {
                                    try {
                                        useIndex = withTimeoutOrNull(2500) { indexAvailable() } ?: false
                                        consent = true
                                    } finally { running = null }
                                }
                                running?.start()
                            }
                        }) { Text("Search for me") }
                        if (profile != BrokerProfile()) TextButton({ edit(BrokerProfile()); more = false }) { Text("Clear my details") }
                    }
                }
            } else {
                item {
                    SectionCard {
                        val brokers = result.matches.distinctBy { it.broker.id }.size
                        Text(when {
                            result.unavailable -> "Public search unavailable"
                            brokers == 0 -> "No matching public listings found"
                            brokers == 1 -> "Possible matches at 1 broker"
                            else -> "Possible matches at $brokers brokers"
                        }, modifier = Modifier.announced(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text(if (result.unavailable) "The search didn’t finish. You can check in your browser."
                            else "Search previews can be incomplete or out of date. Open the listing to check.",
                            style = MaterialTheme.typography.bodySmall)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TextButton({ edit(profile) }) { Text("Edit details") }
                            TextButton({ edit(BrokerProfile()) }) { Text("Clear search") }
                        }
                        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                    }
                }
                if (result.matches.isEmpty()) item {
                    BrowserCompletion(profile) { confirming = it }
                }
                items(result.matches, key = { it.url }) { match ->
                    SectionCard(match.broker.name) {
                        Text(if (match.corroborated) "Multiple details match" else "Possible match",
                            fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.primary)
                        ListingPreview(match)
                        Text(raw(tr("Matches your search") + " · " + match.fields.joinToString(" · ") { tr(it) }),
                            style = MaterialTheme.typography.bodySmall)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton({ openListing(ctx, match.url) }) { Text("Open listing") }
                            Button({ confirming = match }) { Text("Review details") }
                        }
                    }
                }
                if (result.matches.isNotEmpty()) item {
                    var showManual by remember { mutableStateOf(false) }
                    if (showManual) BrowserCompletion(profile) { confirming = it }
                    else TextButton({ showManual = true }) { Text("Check another listing yourself") }
                }
            }
        }
    }
}

/** No embedded login page, challenge interception, clipboard read or automatic external launch. */
@Composable
private fun BrowserCompletion(profile: BrokerProfile, onReview: (BrokerMatch) -> Unit) {
    val ctx = LocalContext.current
    var link by remember { mutableStateOf("") }
    var confirmBrowser by remember { mutableStateOf(false) }
    var showSites by remember { mutableStateOf(false) }
    var site by remember { mutableStateOf<String?>(null) }
    val query = BrokerMatching.browserQuery(profile, site)
    val candidate = remember(link) { BrokerMatching.fromBrowser(link) }
    if (confirmBrowser) {
        AlertDialog(onDismissRequest = { confirmBrowser = false },
            title = { Text("Open DuckDuckGo?") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Your browser and DuckDuckGo will receive this search. It may appear in browser history.")
                    Text(raw(query), fontWeight = FontWeight.SemiBold)
                }
            },
            confirmButton = {
                Button({
                    confirmBrowser = false
                    val uri = Uri.parse("https://duckduckgo.com/").buildUpon()
                        .appendQueryParameter("q", query).build()
                    openListing(ctx, uri.toString())
                }) { Text("Open browser") }
            }, dismissButton = { TextButton({ confirmBrowser = false }) { Text("Cancel") } })
    }
    SectionCard("Check a listing yourself") {
        Box {
            TextButton({ showSites = true }) { Text(site?.let { raw(it) } ?: "Choose a broker (optional)") }
            DropdownMenu(expanded = showSites, onDismissRequest = { showSites = false }) {
                DropdownMenuItem(text = { Text("Choose a broker (optional)") }, onClick = { site = null; showSites = false })
                BrokerMatching.supportedSites.forEach { domain ->
                    DropdownMenuItem(text = { Text(raw(domain)) }, onClick = { site = domain; showSites = false })
                }
            }
        }
        OutlinedButton({ confirmBrowser = true }, Modifier.fillMaxWidth()) { Text("Finish in browser") }
        Text("Complete any verification, open your listing, then paste its public link here.",
            style = MaterialTheme.typography.bodySmall)
        ProfileField("Public listing link", link, keyboard = KeyboardType.Uri, max = 1025) { link = it }
        if (link.isNotBlank() && candidate == null) {
            Text("Use a supported broker’s public HTTPS listing without tracking codes. For other sites, use Add listing in Tracker.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
        candidate?.let { match ->
            Text(raw(match.broker.name), fontWeight = FontWeight.SemiBold)
            Button({ onReview(match) }, Modifier.fillMaxWidth()) { Text("Review listing") }
        }
    }
}
