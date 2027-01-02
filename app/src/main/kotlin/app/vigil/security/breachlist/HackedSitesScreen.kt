package app.vigil.security.breachlist

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.autofill.SiteHosts
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.knowledge.KnowledgeHub
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.asHeading
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.time.Instant
import java.time.LocalDate
import java.time.YearMonth
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Date

private fun day(utcMs: Long): String = DateTimeFormatter.ofLocalizedDate(FormatStyle.LONG).format(Instant.ofEpochMilli(utcMs).atOffset(ZoneOffset.UTC).toLocalDate())
private fun happened(date: String): String = runCatching {
    if (date.length == 7) DateTimeFormatter.ofPattern("LLLL yyyy").format(YearMonth.parse(date)) else DateTimeFormatter.ofLocalizedDate(FormatStyle.LONG).format(LocalDate.parse(date))
}.getOrDefault(date)
private fun userName(i: VaultItem) = listOf("username", "email", "userName", "userDisplayName").firstNotNullOfOrNull { i.fields[it]?.takeIf(String::isNotBlank) }.orEmpty()

/** What a comparison of the open vault found. [result] null: it could not be made. */
private class Checked(val result: MatchResult?, val hidden: Int)

@Composable
private fun checked(items: List<VaultItem>): Checked? {
    val ctx = LocalContext.current.applicationContext
    val list by BreachWatch.list.collectAsState(); val changes by BreachWatch.changes.collectAsState()
    return produceState<Checked?>(null, items, list, changes) {
        value = withContext(Dispatchers.Default) { Checked(runCatching { BreachWatch.check(ctx, items) }.getOrNull(), BreachWatch.hiddenCount(ctx)) }
    }.value
}

/** One line at the top of the vault, only when there is something to do. It says how many, never which. */
@Composable
fun HackedSitesCard(items: List<VaultItem>, onOpen: () -> Unit) {
    if (!BreachWatch.list.collectAsState().value.present) return
    val found = checked(items)?.result?.affected.orEmpty()
    val change = found.count { it.first.verdict == Verdict.CHANGE }; val ask = found.count { it.first.verdict == Verdict.ASK }
    if (change + ask == 0) return
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp).clickable(role = Role.Button, onClick = onOpen),
        colors = CardDefaults.cardColors(containerColor = if (change > 0) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.secondaryContainer)) {
        Row(Modifier.padding(14.dp).heightIn(min = 32.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            val ink = if (change > 0) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onSecondaryContainer
            Icon(Icons.Filled.Warning, null, tint = ink)
            Text(when {
                change == 1 -> "1 password should be changed: the company was hacked"
                change > 1 -> "$change passwords should be changed: the companies were hacked"
                ask == 1 -> "1 login is at a company that was hacked. Is its password newer?"
                else -> "$ask logins are at companies that were hacked. Are their passwords newer?"
            }, Modifier.weight(1f), color = ink, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            Icon(Icons.Filled.ChevronRight, null, tint = ink)
        }
    }
}

/** Reached without a vault: there is nothing to compare yet, and the reason to make one is said plainly. */
@Composable
fun HackedSitesNoVault(onCreate: () -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text("Hacked companies", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text("When a company is hacked, ShieldLark can tell you if you have an account there. For that it compares a signed list with the logins saved in your vault, on this phone. You have no vault yet, so there is nothing to compare.")
        Button(onClick = onCreate, Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("Create a vault") }
    }
}

/** Hacked companies compared with the open vault. Shown only while the vault is unlocked. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HackedSitesScreen(items: List<VaultItem>, onBack: () -> Unit, onOpenItem: (VaultItem) -> Unit) {
    val ctx = LocalContext.current.applicationContext; val scope = rememberCoroutineScope()
    val list by BreachWatch.list.collectAsState(); val knowledge by KnowledgeHub.status.collectAsState()
    val checked = checked(items); val result = checked?.result
    var failed by remember { mutableStateOf(false) }
    // Only the id is kept, and only while the screen lives: the dialog always speaks of the entry as it is now.
    var askChanged by rememberSaveable { mutableStateOf("") }; var askNotMine by rememberSaveable { mutableStateOf("") }
    fun settle(a: Affected) { scope.launch { failed = !withContext(Dispatchers.IO) { BreachWatch.settle(ctx, a) } } }
    BackHandler(onBack = onBack)

    Scaffold(topBar = { TopAppBar(colors = app.vigil.security.ui.securityBarColors(), title = { Text("Hacked companies", modifier = Modifier.asHeading()) }, navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") } }) }) { pad ->
        LazyColumn(Modifier.padding(pad).fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item(key = "top") {
                SectionCard {
                    when {
                        !knowledge.updatesAllowed -> Text("Your plan does not include the list of hacked companies, so nothing was compared.", color = MaterialTheme.colorScheme.error)
                        !list.present && !knowledge.loaded -> Text("Reading the list on this phone…")
                        !list.present -> Text("This phone has no list of hacked companies yet, so nothing was compared.", fontWeight = FontWeight.SemiBold)
                        checked == null -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) { CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp); Text("Comparing your logins with the list…") }
                        result == null -> Text("Your logins could not be compared with the list. Close ShieldLark and open it again.", color = MaterialTheme.colorScheme.error)
                        result.affected.isEmpty() && result.compared == 0 -> Text("No login in your vault has a website saved, so nothing was compared.", fontWeight = FontWeight.SemiBold)
                        result.affected.isEmpty() -> Text(if (checked.hidden > 0) "Nothing new. Logins compared with the list: ${result.compared}." else "Nothing to do because of this list. Logins compared with it: ${result.compared}.", fontWeight = FontWeight.SemiBold)
                        else -> Text(if (result.affected.size == 1) "1 login is at a company that was hacked." else "${result.affected.size} logins are at companies that were hacked.", fontWeight = FontWeight.SemiBold)
                    }
                    if (list.present) Text("Companies on the list: ${list.companies.size}. The list was made on ${day(list.issuedAt)}.", style = MaterialTheme.typography.bodySmall)
                    if (knowledge.updatesAllowed) {
                        Text(if (knowledge.lastSuccess > 0) "Last checked for a newer list: ${DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(knowledge.lastSuccess))}." else "This phone has not reached ShieldLark's server for a newer list yet.", style = MaterialTheme.typography.bodySmall)
                        if (knowledge.lastFailure.isNotEmpty()) Text(knowledge.lastFailure, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                    Text("No list knows every hack. Many are found late or never made public, so a login that is not listed here is not proven safe.", style = MaterialTheme.typography.bodySmall)
                    if ((result?.noWebsite ?: 0) > 0) Text(if (result?.noWebsite == 1) "1 login could not be compared, because it has no public website saved." else "${result?.noWebsite} logins could not be compared, because they have no public website saved.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    if (knowledge.updatesAllowed) TextButton(onClick = { KnowledgeHub.checkNow(ctx) }, enabled = !knowledge.checking) { Text(if (knowledge.checking) "Checking…" else "Check for a newer list") }
                    if (failed) Text("That could not be saved. Please try again.", color = MaterialTheme.colorScheme.error)
                }
            }
            items(result?.affected.orEmpty(), key = { it.item.id }) { a ->
                AffectedCard(a, onOpenItem, onDone = { if (a.first.verdict == Verdict.CHANGE) askChanged = a.item.id else settle(a) }, onNotMine = { askNotMine = a.item.id })
            }
            item(key = "end") {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if ((checked?.hidden ?: 0) > 0) TextButton(onClick = { scope.launch { failed = !withContext(Dispatchers.IO) { BreachWatch.showHidden(ctx) } } }) { Text("Show the entries you hid again") }
                    Text("ShieldLark sends every phone the same signed list. The comparison happens on this phone, and ShieldLark's server never learns which accounts you have.", style = MaterialTheme.typography.bodySmall)
                    if (list.companies.any { SiteHosts.hostOf(it.sourceUrl) == "haveibeenpwned.com" }) Credit()
                }
            }
        }
    }

    result?.affected?.firstOrNull { it.item.id == askChanged }?.let { a ->
        AlertDialog(onDismissRequest = { askChanged = "" },
            title = { Text("The old password is still in your vault") },
            text = { Text("The password saved here is from before ${day(a.first.company.known)}. Save the new one in this login and the warning goes away by itself. If you keep the new password somewhere else, you can hide the warning.") },
            confirmButton = { TextButton(onClick = { askChanged = ""; onOpenItem(a.item) }) { Text("Open this login") } },
            dismissButton = { TextButton(onClick = { askChanged = ""; settle(a) }) { Text("I changed it, hide this") } })
    }
    result?.affected?.firstOrNull { it.item.id == askNotMine }?.let { a ->
        AlertDialog(onDismissRequest = { askNotMine = "" },
            title = { Text("Not your account?") },
            text = { Text("ShieldLark hides this warning for this login. The login stays in your vault. If the company is hacked again, ShieldLark tells you.") },
            confirmButton = { TextButton(onClick = { askNotMine = ""; settle(a) }) { Text("Hide the warning") } },
            dismissButton = { TextButton(onClick = { askNotMine = "" }) { Text("Cancel") } })
    }
}

@Composable
private fun Credit() {
    val uri = LocalUriHandler.current
    TextButton(onClick = { runCatching { uri.openUri("https://haveibeenpwned.com") } }, contentPadding = PaddingValues(0.dp)) {
        Text("Entries marked Have I Been Pwned come from haveibeenpwned.com (CC BY 4.0), shortened by ShieldLark", style = MaterialTheme.typography.bodySmall)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AffectedCard(a: Affected, onOpenItem: (VaultItem) -> Unit, onDone: () -> Unit, onNotMine: () -> Unit) {
    val uri = LocalUriHandler.current; val c = a.first.company
    var noBrowser by remember { mutableStateOf(false) }
    SectionCard {
        Text(raw(a.item.title), modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        userName(a.item).takeIf { it.isNotEmpty() }?.let { Text(raw(it), style = MaterialTheme.typography.bodySmall) }
        Text(when (a.first.verdict) {
            Verdict.CHANGE -> "You have an account there. Change this password."
            Verdict.ASK -> "Is this password from after ${day(c.known)}? This login came into your vault later, so ShieldLark cannot tell. If you are not sure, change it."
            Verdict.WATCH -> "Passwords are not listed as stolen here. You do not have to change this one, but watch for scams."
            Verdict.NO_PASSWORD -> if (a.item.type == ItemType.PASSKEY) "You sign in with a passkey here. It cannot be used from a stolen list, so nothing needs changing." else "No password is saved in this login."
        }, color = if (a.first.verdict == Verdict.CHANGE) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.SemiBold)

        a.hits.forEachIndexed { n, h ->
            if (n > 0) HorizontalDivider()
            Text("${h.company.name} was hacked", fontWeight = FontWeight.SemiBold)
            Text("Happened: ${happened(h.company.date)}. Reported: ${day(h.company.known)}.", style = MaterialTheme.typography.bodySmall)
            Text(raw(h.company.summary), style = MaterialTheme.typography.bodyMedium)
            Text("Taken:", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
            h.company.exposed.forEach { Text(it.label, Modifier.padding(start = 12.dp), style = MaterialTheme.typography.bodySmall) }
            TextButton(onClick = { runCatching { uri.openUri(h.company.sourceUrl) } }, contentPadding = PaddingValues(0.dp)) { Text("Source: ${h.company.sourceName}") }
        }

        if (a.samePassword.isNotEmpty()) {
            Text("These logins use the same password. Change it there too:", color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.SemiBold)
            a.samePassword.take(20).forEach { TextButton(onClick = { onOpenItem(it) }, contentPadding = PaddingValues(horizontal = 12.dp)) { Text(raw(it.title)) } }
            if (a.samePassword.size > 20) Text("And ${a.samePassword.size - 20} more.")
        }

        Text("What to do", fontWeight = FontWeight.SemiBold)
        BreachMatch.steps(a).forEachIndexed { i, s -> Row { Text("${i + 1}.", Modifier.widthIn(min = 26.dp), color = MaterialTheme.colorScheme.primary); Text(s, style = MaterialTheme.typography.bodyMedium) } }

        // The address comes from the person's own vault, never from the list.
        val host = SiteHosts.hostOf(a.item.fields["url"] ?: a.item.fields["rpId"])
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (host != null && a.first.verdict <= Verdict.ASK) Button(onClick = { noBrowser = runCatching { uri.openUri("https://$host") }.isFailure }, Modifier.heightIn(min = 48.dp)) { Text("Open $host") }
            OutlinedButton(onClick = { onOpenItem(a.item) }, Modifier.heightIn(min = 48.dp)) { Text("Open this login") }
            OutlinedButton(onClick = onDone, Modifier.heightIn(min = 48.dp)) { Text(when (a.first.verdict) { Verdict.CHANGE -> "I changed it"; Verdict.ASK -> "My password is newer"; else -> "Got it" }) }
            TextButton(onClick = onNotMine, Modifier.heightIn(min = 48.dp)) { Text("Not my account") }
        }
        if (noBrowser) Text("No browser could be opened. Open your browser and type the address yourself.", color = MaterialTheme.colorScheme.error)
    }
}
