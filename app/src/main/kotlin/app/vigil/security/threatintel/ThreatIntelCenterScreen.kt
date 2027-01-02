package app.vigil.security.threatintel

import android.text.format.DateUtils
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import app.vigil.security.i18n.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Severity
import app.vigil.security.knowledge.KnowledgeHub
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.EventNav
import app.vigil.security.ui.FeatureToggleRow
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.SeverityChip
import app.vigil.security.ui.StatusTile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.barTitleStyle

/**
 * Threat intelligence center. Everything on it is read from the live engine: the counts are counted from the list in
 * memory, the matches are the ones the checks recorded, and a lookup is answered by the same code the checks use.
 * When there is nothing yet, it says so.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ThreatIntelCenterScreen(onBack: () -> Unit = {}) {
    val ctx = LocalContext.current
    var status by remember { mutableStateOf<ThreatIntelEngine.EngineStatus?>(null) }
    var matches by remember { mutableStateOf<List<IntelMatch>>(emptyList()) }
    var feed by remember { mutableStateOf(ThreatFeedClient.state(ctx)) }

    // Counting a full list takes a few milliseconds, so it runs off the main thread, and at most twice a second even
    // if matches arrive in a burst. A StateFlow always hands a slow collector its newest value, so the last state is
    // always the one shown.
    LaunchedEffect(Unit) {
        ThreatIntelEngine.revision.collect {
            val fresh = withContext(Dispatchers.Default) { ThreatIntelEngine.status() to ThreatIntelEngine.recentMatches() }
            status = fresh.first
            matches = fresh.second
            feed = ThreatFeedClient.state(ctx)
            delay(500)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text("Threat intelligence", modifier = Modifier.asHeading(), style = barTitleStyle(), fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") }
                }
            )
        }
    ) { padding ->
        Column(
            Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            ListCard(status)
            LookupCard(flawListOn = feed.enabled)
            MatchesCard(matches)
            ContentsCard(status)
            RulesCard()
            OptionalListCard(feed) { feed = ThreatFeedClient.state(ctx) }
        }
    }
}

private fun day(ts: Long): String = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(ts))
private fun dayTime(ts: Long): String = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(ts))
private fun ago(ts: Long): String = DateUtils.getRelativeTimeSpanString(ts, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS).toString()
private fun count(n: Int): String = "%,d".format(n)

private fun kindLabel(kind: IntelKind, many: Boolean): String = when (kind) {
    IntelKind.DOMAIN -> if (many) "Websites" else "Website"
    IntelKind.URL -> if (many) "Single pages" else "Single page"
    IntelKind.FILE_HASH, IntelKind.APK_HASH -> if (many) "Files" else "File"
    IntelKind.PHONE -> if (many) "Phone numbers" else "Phone number"
    IntelKind.VULNERABILITY -> if (many) "Software flaws being exploited" else "Software flaw"
    IntelKind.IP -> if (many) "Internet addresses" else "Internet address"
    else -> "Other"
}

private fun bandSeverity(band: IntelBand): Severity = when (band) {
    IntelBand.PROOF -> Severity.CRITICAL
    IntelBand.SUPPORT -> Severity.MEDIUM
    else -> Severity.LOW
}

@Composable
private fun Note(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun Problem(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
}

// ---------------------------------------------------------------------------------------------
// The list itself: version, age, last problem
// ---------------------------------------------------------------------------------------------

@Composable
private fun ListCard(status: ThreatIntelEngine.EngineStatus?) {
    SectionCard("ShieldLark's threat list") {
        if (status == null) { Note("Reading the list…"); return@SectionCard }
        val list = status.list
        val state = IntelListText.state(list.packVersion, ThreatIntelEngine.packEntries())
        val hasPack = state != IntelListText.State.NO_LIST
        val updatesAllowed = KnowledgeHub.status.collectAsState().value.updatesAllowed
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatusTile(
                label = if (state == IntelListText.State.SIGNED) "Signed list" else "Threat list",
                ok = hasPack,
                detail = if (!hasPack && !updatesAllowed) "Not in your plan" else IntelListText.tile(state, list.packVersion),
                modifier = Modifier.weight(1f),
                icon = Icons.Outlined.Shield,
            )
            StatusTile(
                label = "Listed threats",
                ok = list.total > 0,
                detail = if (list.total == 0) "None yet" else "${count(list.total)} · ${count(list.strong)} proven",
                modifier = Modifier.weight(1f),
                icon = Icons.Outlined.Storage,
            )
        }
        if (!hasPack) {
            Text(IntelListText.headline(updatesAllowed), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
            Note(IntelListText.noListNote(updatesAllowed))
        } else {
            if (list.packIssuedAt > 0) Note("Published ${day(list.packIssuedAt)} (${ago(list.packIssuedAt)}).")
            if (status.packSince > 0) Note("On this phone since ${day(status.packSince)} (${ago(status.packSince)}).")
            Note(IntelListText.originNote(state, count(list.strong)))
        }
        status.packProblem?.let { Problem("The latest update could not be used: $it (${ago(status.packProblemAt)}). The list above stays in use.") }
        list.storeProblem?.let { Problem(it) }
        val skipped = list.skipped
        if (skipped.total > 0) {
            val parts = listOfNotNull(
                "${count(skipped.invalid)} not valid".takeIf { skipped.invalid > 0 },
                "${count(skipped.noConfidence)} with no confidence stated".takeIf { skipped.noConfidence > 0 },
                "${count(skipped.expired)} already expired".takeIf { skipped.expired > 0 },
                "${count(skipped.protectedSite)} naming a well-known site as a whole".takeIf { skipped.protectedSite > 0 },
                "${count(skipped.overLimit)} over the size limit".takeIf { skipped.overLimit > 0 },
            )
            Note("${count(skipped.total)} ${if (skipped.total == 1) "entry of this list was" else "entries of this list were"} left out: ${parts.joinToString(", ")}.")
        }
        OutlinedButton(onClick = { EventNav.request.value = "knowledge" }) { Text(if (updatesAllowed) "Knowledge updates" else "See plans with knowledge updates") }
    }
}

// ---------------------------------------------------------------------------------------------
// Manual lookup
// ---------------------------------------------------------------------------------------------

/** A finished lookup: the text that was looked up and the answer (null when Vigil could not tell what the text is). */
private class Looked(val input: String, val answer: IntelCore.Answer?)

@Composable
private fun LookupCard(flawListOn: Boolean) {
    val scope = rememberCoroutineScope()
    var input by remember { mutableStateOf("") }
    var looked by remember { mutableStateOf<Looked?>(null) }

    fun run() {
        val text = input.trim()
        if (text.isEmpty()) return
        scope.launch { looked = Looked(text, withContext(Dispatchers.Default) { ThreatIntelEngine.lookupAny(text) }) }
    }

    SectionCard("Look something up") {
        Note("Type or paste a link, a site name, a file fingerprint (SHA-256) or a phone number with its country code. The lookup happens on this phone; nothing is sent anywhere.")
        OutlinedTextField(
            value = input,
            onValueChange = { input = it.take(2000); looked = null },
            label = { Text("Link, site, file fingerprint or number") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
            keyboardActions = KeyboardActions(onSearch = { run() }),
            modifier = Modifier.fillMaxWidth(),
        )
        Button(onClick = { run() }, enabled = input.isNotBlank()) { Text("Look up") }
        looked?.let { LookupResult(it, flawListOn) }
    }
}

@Composable
private fun LookupResult(looked: Looked, flawListOn: Boolean) {
    val answer = looked.answer
    HorizontalDivider()
    if (answer == null) {
        Text("ShieldLark could not tell what that is.", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
        Note("Enter a link, a site name like example.com, a 64-character file fingerprint, or a phone number that starts with + and the country code.")
        return
    }
    val f = answer.finding
    val band = f?.band ?: IntelBand.NONE
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(IntelConsult.headline(band, answer.kind), Modifier.weight(1f), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        if (f != null) SeverityChip(bandSeverity(band), "${f.score} of 100")
    }
    Note("Checked as: ${kindLabel(answer.kind, many = false).lowercase()} · ${answer.query}")
    if (f == null && answer.kind == IntelKind.VULNERABILITY) {
        // Flaw numbers are only known from the optional CISA list, so "not listed" means two different things.
        Text(
            if (flawListOn) "CISA's list of flaws being used in attacks does not include this one. That is not proof the flaw is harmless."
            else "ShieldLark can only look up flaw numbers while the CISA exploited-flaw list at the bottom of this screen is switched on.",
            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface,
        )
        return
    }
    Text(IntelConsult.advice(band, answer.kind), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
    if (f == null) return

    Text(f.listedText(), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurface)
    if (answer.kind == IntelKind.URL) Note(if (answer.exactLink) "This exact page is listed." else "The site this page is on is listed: ${f.value}")
    else if (f.kind == IntelKind.DOMAIN && f.value != answer.query) Note("Matched the listed site ${f.value}.")
    if (f.why.isNotBlank()) Note("Reported as: ${f.why}")
    Spacer(Modifier.height(2.dp))
    Text("Why", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
    for (e in f.evidence) {
        val who = when (e.sourceClass) {
            SourceClass.SIGNED -> "in the list signed by ShieldLark"
            SourceClass.USER -> "reported on this phone"
            SourceClass.UNSIGNED -> "not signed by ShieldLark, so it only supports other evidence"
        }
        val until = if (e.expiresAt == 0L) "no expiry" else "counts until ${day(e.expiresAt)}"
        Bullet("${e.source}: confidence ${e.confidence} of 100, $who, $until")
    }
    Note(
        when (band) {
            IntelBand.PROOF -> "A score of 80 or more that ShieldLark's signed list backs is treated as proof."
            IntelBand.SUPPORT -> "A score of 50 or more is likely but not proven. It backs up other warning signs and never alerts alone."
            else -> "A score under 50 is a weak signal: a hint, not proof."
        } + if (f.expiresAt == 0L) " This listing has no expiry." else " This listing stops counting on ${day(f.expiresAt)}."
    )
}

// ---------------------------------------------------------------------------------------------
// Matches on this phone
// ---------------------------------------------------------------------------------------------

@Composable
private fun MatchesCard(matches: List<IntelMatch>) {
    var showAll by remember { mutableStateOf(false) }
    SectionCard("Matches on this phone") {
        if (matches.isEmpty()) {
            Note("Nothing on this phone has matched the threat list yet. When a link, file, site name or number that ShieldLark checks is on the list, it shows here.")
            return@SectionCard
        }
        val shown = if (showAll) matches else matches.take(8)
        shown.forEachIndexed { i, m ->
            if (i > 0) HorizontalDivider()
            Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        if (m.kind == IntelKind.FILE_HASH || m.kind == IntelKind.APK_HASH) "File ${m.value.take(12)}…" else m.value,
                        style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Note("${m.where} · ${dayTime(m.ts)}" + if (m.count > 1) " · ${count(m.count)} times" else "")
                    Note("Listed by ${m.sources.take(3).joinToString(", ")}" + if (m.sources.size > 3) " and ${m.sources.size - 3} more" else "")
                }
                Spacer(Modifier.width(8.dp))
                SeverityChip(bandSeverity(m.band), IntelConsult.headline(m.band, m.kind))
            }
        }
        if (matches.size > 8) TextButton(onClick = { showAll = !showAll }) { Text(if (showAll) "Show fewer" else "Show all ${matches.size}") }
    }
}

// ---------------------------------------------------------------------------------------------
// What is on the list: real counts by type and by source
// ---------------------------------------------------------------------------------------------

@Composable
private fun CountRow(label: String, n: Int) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
        Text(count(n), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurface)
    }
}

@Composable
private fun ContentsCard(status: ThreatIntelEngine.EngineStatus?) {
    SectionCard("What is on the list") {
        val list = status?.list
        if (list == null || list.total == 0) {
            Note("Nothing is listed yet.")
            return@SectionCard
        }
        Text("By type", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
        // Several internal types share a label ("Files"), so the rows are grouped by what the person reads.
        list.byKind.groupBy { kindLabel(it.first, many = true) }.map { it.key to it.value.sumOf { p -> p.second } }
            .sortedByDescending { it.second }.forEach { CountRow(it.first, it.second) }
        HorizontalDivider()
        Text("By source", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
        list.bySource.take(12).forEach { CountRow(it.first, it.second) }
        if (list.bySource.size > 12) Note("and ${list.bySource.size - 12} more sources")
        Note("An entry named by two sources is counted once under each.")
        if (list.onThisPhone > 0) Note("${count(list.onThisPhone)} ${if (list.onThisPhone == 1) "entry was" else "entries were"} recorded on this phone and ${if (list.onThisPhone == 1) "is" else "are"} kept encrypted.")
    }
}

// ---------------------------------------------------------------------------------------------
// The rule, stated once
// ---------------------------------------------------------------------------------------------

@Composable
private fun RulesCard() {
    SectionCard("How ShieldLark decides") {
        Bullet("Every source's confidence is combined into one score from 0 to 100, and ShieldLark shows how many sources agree.")
        Bullet("Known threat: 80 or more, with ShieldLark's signed list itself rating it 50 or more. Only this can raise an alert or block a site by itself.")
        Bullet("Likely threat: 50 to 79. It backs up other warning signs and never alerts alone.")
        Bullet("Weak signal: under 50, for example one low-confidence source. A hint, shown as a note.")
        Bullet("Not listed means unknown. It never means safe, and it never means dangerous.")
        Bullet("A listing can only add to what ShieldLark's other checks found. It never lowers a warning.")
    }
}

// ---------------------------------------------------------------------------------------------
// The one optional direct list
// ---------------------------------------------------------------------------------------------

@Composable
private fun OptionalListCard(feed: ThreatFeedClient.State, refresh: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }

    fun update() {
        if (busy) return
        busy = true
        scope.launch {
            try { ThreatFeedClient.pullNow(ctx) } finally { busy = false; refresh() }
        }
    }

    SectionCard("Optional: exploited software flaws") {
        FeatureToggleRow(
            icon = Icons.Outlined.BugReport,
            title = "CISA exploited-flaw list",
            subtitle = "A public list from cisa.gov, downloaded about once a day.",
            checked = feed.enabled,
            onCheckedChange = { on ->
                ThreatFeedClient.setCisaKevEnabled(ctx, on)
                refresh()
                if (on) update()
            },
        )
        Note("Lets you look up a CVE number above to see whether attackers are using that flaw. It comes straight from the US cybersecurity agency and is not signed by ShieldLark, so it only answers lookups and never raises an alert. Off unless you turn it on.")
        if (feed.enabled) {
            when {
                busy -> Note("Downloading the list…")
                feed.lastOkMs > 0 -> Note("${count(feed.entries)} flaws on this phone" + (if (feed.catalogVersion.isNotBlank()) ", CISA version ${feed.catalogVersion}" else "") + ". Last checked ${ago(feed.lastOkMs)}.")
                feed.lastError == null -> Note("Not downloaded yet.")
            }
            if (!busy) feed.lastError?.let { Problem(it) }
            OutlinedButton(onClick = { update() }, enabled = !busy) { Text(if (busy) "Updating…" else "Update now") }
        }
    }
}
