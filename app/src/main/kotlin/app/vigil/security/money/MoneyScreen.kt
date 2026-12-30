@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class, androidx.compose.material3.ExperimentalMaterial3Api::class)

package app.vigil.security.money

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.vigil.security.ai.Milestone
import app.vigil.security.ai.Subscriptions
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.choiceRow
import app.vigil.security.ui.toggleRow
import java.time.LocalDate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The list as it stands now; redrawn when a notice, a payment or a mark changes. Null while loading. */
@Composable
private fun rememberItems(): List<Item>? {
    val ctx = LocalContext.current.applicationContext
    val rows by Subscriptions.items.collectAsStateWithLifecycle()
    val state by Money.state.collectAsStateWithLifecycle()
    return produceState<List<Item>?>(null, rows, state) {
        value = withContext(Dispatchers.IO) { runCatching { Money.items(ctx) }.getOrNull() }
    }.value
}

/** Home screen card. */
@Composable
fun MoneyCard(onOpen: () -> Unit) {
    val ctx = LocalContext.current
    val items = rememberItems()
    Card(onClick = onOpen, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Subscriptions & bills", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            if (items.isNullOrEmpty()) Text(if (Subscriptions.enabled(ctx)) "Nothing found yet." else "Finding is off. Tap to turn it on.")
            else {
                val totals = MoneyHub.totals(items)
                totals.byCurrency.forEach { Text("About ${MoneyText.format(it.monthly, it.currency)} a month") }
                if (totals.unknown > 0) Text("Not counted, price or cycle unknown: ${totals.unknown}", style = MaterialTheme.typography.bodySmall)
                items.firstOrNull { it.next != null && it.status != Status.IGNORED }?.let { Text("Next: ${it.name} · ${it.next!!.date}") }
                MoneyHub.suggestions(items, LocalDate.now()).firstOrNull()?.let { Text(it.title, color = MaterialTheme.colorScheme.primary) }
            }
        }
    }
}

private fun open(ctx: Context, uri: String, email: Boolean): Boolean = runCatching {
    ctx.startActivity(Intent(if (email) Intent.ACTION_SENDTO else Intent.ACTION_VIEW, Uri.parse(uri)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
}.isSuccess

@Composable
fun MoneyScreen(onBack: () -> Unit = {}) {
    val ctx = LocalContext.current
    val app = ctx.applicationContext
    val scope = rememberCoroutineScope()
    val items = rememberItems()
    val state by Money.state.collectAsStateWithLifecycle()
    var detect by remember { mutableStateOf(Subscriptions.enabled(app)) }
    var error by remember { mutableStateOf("") }
    var editing by remember { mutableStateOf<Item?>(null) }
    var addNew by remember { mutableStateOf(false) }
    var cancelling by remember { mutableStateOf<Item?>(null) }
    var forgetting by remember { mutableStateOf<Item?>(null) }
    var idle by remember { mutableStateOf(emptyMap<String, Int>()) }
    var leaving by remember { mutableStateOf("") }
    var told by remember { mutableStateOf(emptyMap<String, String>()) }
    /** The email a list asks for, waiting for the person to read it and tap Send. */
    var sending by remember { mutableStateOf<Pair<MailList, Unsubscriber.Letter>?>(null) }
    val today = LocalDate.now()
    fun work(block: () -> Unit) {
        scope.launch {
            error = if (withContext(Dispatchers.IO) { runCatching(block) }.isSuccess) "" else "Could not save. Check storage and try again."
        }
    }
    LaunchedEffect(Unit) {
        work { Money.load(app); Subscriptions.load(app) }
        MoneyWorker.sync(app)
        if (detect) MoneyWorker.scanNow(app)
    }
    LaunchedEffect(items) { if (items != null) idle = withContext(Dispatchers.IO) { Usage.idleDays(app, items) } }

    LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(vertical = 16.dp)) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Subscriptions & bills", Modifier.asHeading(), style = MaterialTheme.typography.titleLarge)
                Row(Modifier.fillMaxWidth().toggleRow(detect) { on ->
                    Subscriptions.enable(app, on); detect = on; MoneyWorker.sync(app); if (on) MoneyWorker.scanNow(app)
                }, verticalAlignment = Alignment.CenterVertically) {
                    Text("Find them automatically", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                    Switch(checked = detect, onCheckedChange = null)
                }
                Text("Reads your connected email, texts where allowed, payment notifications and Google Play's subscription page when you open it. It stays on this phone. Vigil never pays or moves money.", style = MaterialTheme.typography.bodySmall)
                if (state.scanNote.isNotEmpty()) Text("Could not read: ${state.scanNote}", color = MaterialTheme.colorScheme.error)
                if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Button({ addNew = true }) { Text("Add manually") }
                    OutlinedButton({ open(ctx, CancelRoutes.PLAY, false) }) { Text("Google Play subscriptions") }
                }
            }
        }
        if (items != null) {
            item {
                val totals = MoneyHub.totals(items)
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp)) {
                        if (totals.byCurrency.isEmpty()) Text("No total yet. A total needs a price and how often it is charged.")
                        totals.byCurrency.forEach {
                            Text("${MoneyText.format(it.monthly, it.currency)} a month · ${MoneyText.format(it.yearly, it.currency)} a year", fontWeight = FontWeight.Bold)
                            if (it.unchecked > 0) Text("Includes items you have not checked: ${it.unchecked}", style = MaterialTheme.typography.bodySmall)
                        }
                        if (totals.unknown > 0) Text("Not counted, price or cycle unknown: ${totals.unknown}", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            val tips = MoneyHub.suggestions(items, today, idle)
            if (tips.isNotEmpty()) item { Text("Good to know", Modifier.asHeading(), style = MaterialTheme.typography.titleMedium) }
            items(tips.take(10)) { tip ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp)) {
                        Text(tip.title, fontWeight = FontWeight.SemiBold)
                        Text(tip.evidence, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            if (items.isEmpty()) item { Text("Nothing found yet. Connect email in Vigil, or add one yourself.") }
            items(items, key = { it.key }) { item ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(raw(item.name), fontWeight = FontWeight.Bold)
                        Text((item.price?.let { MoneyText.format(it, item.currency) } ?: "price unknown") + " · " + item.cycle.label)
                        if (item.priceSource.isNotEmpty()) Text("Price from: ${item.priceSource}", style = MaterialTheme.typography.bodySmall)
                        if (item.cycleSource.isNotEmpty()) Text("Cycle from: ${item.cycleSource}", style = MaterialTheme.typography.bodySmall)
                        item.rows.filter { it.source == "Connected email" }.distinctBy { it.sender to it.mailbox }.forEach { notice ->
                            Text(raw("From: " + notice.sender.ifBlank { "Sender unavailable" }), style = MaterialTheme.typography.bodySmall)
                            Text(raw("Received in: " + notice.mailbox.ifBlank { "Mailbox unavailable" }), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                        }
                        val next = item.next
                        if (next == null) Text("Next date: unknown")
                        else {
                            Text(next.kind.label + " " + next.date + if (next.estimated) " (estimated)" else "")
                            Text("Date from: ${next.source}", style = MaterialTheme.typography.bodySmall)
                        }
                        if (item.statusNote.isNotEmpty()) Text(item.statusNote)
                        if (item.status == Status.NOT_CONFIRMED) Text("Not confirmed", color = MaterialTheme.colorScheme.error)
                        if (item.status == Status.CANCELLED) Text("Cancelled", fontWeight = FontWeight.SemiBold)
                        item.rows.lastOrNull { it.quote.isNotEmpty() }?.let { Text(raw("“${it.quote}”"), style = MaterialTheme.typography.bodySmall) }
                        FlowRow {
                            if (item.status != Status.CANCELLED) TextButton({ cancelling = item }) { Text("Cancel it") }
                            TextButton({ editing = item }) { Text(if (item.checked) "Edit" else "Check") }
                            if (item.status == Status.IGNORED) TextButton({ work { Money.mark(app, item.key) { it.copy(ignored = false) } } }) { Text("Show again") }
                            else TextButton({ work { Money.mark(app, item.key) { it.copy(ignored = true) } } }) { Text("Hide") }
                            TextButton({ forgetting = item }) { Text("Remove") }
                        }
                    }
                }
            }
        }
        if (state.lists.isNotEmpty()) {
            item {
                Text("Mailing lists", Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                Text("Newsletters and promotions, not paid subscriptions. Mail that failed the scam check is left out.", style = MaterialTheme.typography.bodySmall)
            }
            state.lists.groupBy { it.inbox }.forEach { (account, lists) ->
                item {
                    Text(raw("$account · ${lists.size}"), Modifier.asHeading(), style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
                }
                items(lists, key = { "list:" + it.listKey }) { list ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp)) {
                            Text(raw(list.name), fontWeight = FontWeight.SemiBold)
                            Text(raw("From: ${list.address}"), style = MaterialTheme.typography.bodyMedium)
                            Text(raw("Received in: ${list.inbox}"), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                            val still = Unsubscriber.ignored(list)
                            if (list.done.isNotEmpty()) Text(if (still) "Request sent on ${list.done}, and it still sends. Mark its mail as spam." else "Request sent on ${list.done}", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                            else if (list.asked.isNotEmpty()) Text("Opened on ${list.asked}. Did you finish it there?", style = MaterialTheme.typography.bodySmall)
                            told[list.listKey]?.let { Text(raw(it), Modifier.announced(), style = MaterialTheme.typography.bodyMedium) }
                            FlowRow {
                                // The person's tap is the go-ahead: Vigil does it here, and opens a page only when the sender leaves no other way.
                                if (list.done.isEmpty() || still) Button({
                                    leaving = list.listKey
                                    scope.launch {
                                        val r = runCatching { Unsubscriber.run(app, list) }.getOrDefault(Unsubscriber.Result.None)
                                        if (r is Unsubscriber.Result.Review) sending = list to r.letter
                                        else told = told + (list.listKey to if (r is Unsubscriber.Result.Finish && !open(ctx, r.uri, r.email)) tr("No app on this phone could open that.") else Unsubscriber.say(list, r))
                                        leaving = ""
                                    }
                                }, enabled = leaving.isEmpty()) { Text(if (leaving == list.listKey) "Unsubscribing..." else "Unsubscribe") }
                                if (list.done.isEmpty() && list.asked.isNotEmpty()) TextButton({ work { Money.update(app) { s -> s.copy(lists = s.lists.map { if (it.listKey == list.listKey) it.copy(done = today.toString(), asked = "") else it }) } } }) { Text("Yes, I finished") }
                            }
                        }
                    }
                }
            }
        }
    }

    // The sender chose the address and the words, and it goes out in the person's name: they see all of it before it is sent.
    sending?.let { (list, letter) ->
        AlertDialog(onDismissRequest = { sending = null }, title = { Text("Send this email?") }, text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("This sender only takes an email to stop its mail. The sender wrote the text below. Send it only if it asks for nothing but to unsubscribe.")
                Text(raw(Unsubscriber.shown(letter)), style = MaterialTheme.typography.bodyMedium)
            }
        }, confirmButton = {
            TextButton({
                sending = null; leaving = list.listKey
                scope.launch {
                    val r = runCatching { Unsubscriber.run(app, list, letter) }.getOrDefault(Unsubscriber.Result.None)
                    if (r is Unsubscriber.Result.Review) sending = list to r.letter   // it changed since it was shown: ask again
                    else told = told + (list.listKey to if (r is Unsubscriber.Result.Finish && !open(ctx, r.uri, r.email)) tr("No app on this phone could open that.") else Unsubscriber.say(list, r))
                    leaving = ""
                }
            }) { Text("Send") }
        }, dismissButton = { TextButton({ sending = null }) { Text("Do not send") } })
    }

    cancelling?.let { item ->
        fun asked() = work { Money.mark(app, item.key) { it.copy(cancelAsked = today.toString(), sawConfirmation = "") } }
        AlertDialog(onDismissRequest = { cancelling = null }, title = { Text(raw(item.name)) }, text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Pick a way. You do the last step yourself. It stays \"not confirmed\" until a confirmation arrives or you say you saw one.")
                CancelRoutes.forItem(item).forEach { route ->
                    OutlinedButton({ if (open(ctx, route.uri, route.email)) asked() else error = "No app on this phone could open that." }) { Text(route.label) }
                }
                if (MoneyAgent.ready(app)) {
                    Button({ asked(); MoneyAgent.start(app, CancelRoutes.task(item.name)); cancelling = null }) { Text("Let the assistant take me there") }
                    Text(raw(CancelRoutes.task(item.name)), style = MaterialTheme.typography.bodySmall)
                }
                TextButton({ work { Money.mark(app, item.key) { it.copy(sawConfirmation = today.toString()) } }; cancelling = null }) { Text("I saw the cancellation confirmation") }
            }
        }, confirmButton = { TextButton({ cancelling = null }) { Text("Close") } })
    }
    forgetting?.let { item ->
        AlertDialog(onDismissRequest = { forgetting = null }, title = { Text("Remove this record?") },
            text = { Text("This removes it from Vigil only. It does not cancel anything.") },
            confirmButton = { TextButton({ work { Money.forget(app, item) }; forgetting = null }) { Text("Remove") } },
            dismissButton = { TextButton({ forgetting = null }) { Text("Keep") } })
    }
    if (addNew || editing != null) EntryDialog(editing, close = { addNew = false; editing = null }) { name, cents, currency, cycle, date, kind ->
        work { Money.add(app, name, cents, currency, cycle, date, kind) }
        addNew = false; editing = null
    }
}

@Composable
private fun EntryDialog(item: Item?, close: () -> Unit, save: (String, Long?, String, Cycle, String, Milestone) -> Unit) {
    var name by remember { mutableStateOf(item?.name.orEmpty()) }
    var price by remember { mutableStateOf(item?.price?.let { "${it / 100}.${(it % 100).toString().padStart(2, '0')}" }.orEmpty()) }
    var cycle by remember { mutableStateOf(item?.cycle ?: Cycle.UNKNOWN) }
    var date by remember { mutableStateOf(item?.next?.takeUnless { it.estimated }?.date?.toString().orEmpty()) }
    var kind by remember { mutableStateOf(item?.next?.kind ?: Milestone.RENEW) }
    val cents = price.trim().takeIf { Regex("""\d{1,6}(\.\d{2})?""").matches(it) }?.let(MoneyText::cents)
    val dateOk = date.isEmpty() || runCatching { LocalDate.parse(date).year in 2000..2199 }.getOrDefault(false)
    AlertDialog(onDismissRequest = close, title = { Text("Subscription or bill") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            OutlinedTextField(name, { name = it.take(64) }, singleLine = true, label = { Text("Service") }, enabled = item == null)
            OutlinedTextField(price, { price = it.take(10) }, singleLine = true, label = { Text("Price, like 9.99 (optional)") }, isError = price.isNotBlank() && cents == null)
            Cycle.entries.forEach { c ->
                Row(Modifier.fillMaxWidth().choiceRow(cycle == c) { cycle = c }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(cycle == c, null, Modifier.padding(8.dp)); Text(c.label)
                }
            }
            OutlinedTextField(date, { date = it.trim().take(10) }, singleLine = true, label = { Text("Date YYYY-MM-DD (optional)") }, isError = !dateOk)
            if (date.isNotEmpty()) Milestone.entries.forEach { k ->
                Row(Modifier.fillMaxWidth().choiceRow(kind == k) { kind = k }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(kind == k, null, Modifier.padding(8.dp)); Text(k.label)
                }
            }
        }
    }, confirmButton = {
        Button({ save(name, cents, item?.currency?.ifEmpty { "USD" } ?: "USD", cycle, date, kind) },
            enabled = name.isNotBlank() && dateOk && (price.isBlank() || cents != null)) { Text("Save") }
    }, dismissButton = { TextButton(close) { Text("Close") } })
}
