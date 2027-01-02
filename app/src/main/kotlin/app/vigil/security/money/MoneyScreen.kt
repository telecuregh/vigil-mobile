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
import app.vigil.security.ui.expands
import app.vigil.security.ui.toggleRow
import java.time.LocalDate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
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
    val items = rememberItems()?.filterNot { it.status == Status.IGNORED }.orEmpty()
    if (items.isEmpty()) return
    Card(onClick = onOpen, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Subscriptions & bills", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            app.vigil.security.ui.PrivateDetails {
                val totals = MoneyHub.totals(items)
                totals.byCurrency.forEach { Text("About ${MoneyText.format(it.monthly, it.currency)} a month") }
                if (totals.unknown > 0) Text("Not counted, price or cycle unknown: ${totals.unknown}", style = MaterialTheme.typography.bodySmall)
                items.firstOrNull { it.next != null && it.status != Status.IGNORED }?.let { Text("Next: ${it.name} · ${it.next!!.date}") }
                MoneyHub.suggestions(items, LocalDate.now()).firstOrNull()?.let { Text(it.title, color = MaterialTheme.colorScheme.primary) }
            }
        }
    }
}

/** Avoid routing the account or mailing-list link back to Vigil when it is the default browser. */
internal fun openSubscriptionRoute(ctx: Context, uri: String, email: Boolean): Boolean = runCatching {
    if (email) require(uri.startsWith("mailto:", true)) else require(Unsubscriber.fit(uri))
    val intent = Intent(if (email) Intent.ACTION_SENDTO else Intent.ACTION_VIEW, Uri.parse(uri))
    val target = if (!email && intent.resolveActivity(ctx.packageManager)?.packageName == ctx.packageName) {
        Intent.createChooser(intent, tr("Choose a browser")).apply {
            putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS, arrayOf(
                android.content.ComponentName(ctx, app.vigil.security.ui.MainActivity::class.java)))
        }
    } else intent
    ctx.startActivity(target.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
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
    var unsafeLists by remember { mutableStateOf(emptySet<String>()) }
    var told by remember { mutableStateOf(emptyMap<String, String>()) }
    /** The email a list asks for, waiting for the person to read it and tap Send. */
    var sending by remember { mutableStateOf<Pair<MailList, Unsubscriber.Letter>?>(null) }
    val today = LocalDate.now()
    fun work(block: () -> Unit) {
        scope.launch {
            error = if (withContext(Dispatchers.IO) { runCatching(block) }.isSuccess) "" else "Could not save. Check storage and try again."
        }
    }
    fun unsubscribe(list: MailList, approved: Unsubscriber.Letter? = null, manual: Unsubscriber.Result.Finish? = null) {
        if (leaving.isNotEmpty()) return
        leaving = list.listKey
        told = told - list.listKey
        scope.launch {
            try {
                val result = if (manual != null) Unsubscriber.manual(list, manual) else Unsubscriber.run(app, list, approved)
                unsafeLists = if (result is Unsubscriber.Result.Unsafe) unsafeLists + list.listKey else unsafeLists - list.listKey
                if (result is Unsubscriber.Result.Review) {
                    sending = list to result.letter
                } else {
                    val message = if (result is Unsubscriber.Result.Finish &&
                        !Unsubscriber.handoff(app, list, result) { uri, mail -> openSubscriptionRoute(ctx, uri, mail) }) {
                        if (result.email) tr("No email app opened. Try the unsubscribe page or your inbox.")
                        else tr("No browser opened. Try the email option or your inbox.")
                    } else Unsubscriber.say(list, result)
                    told = told + (list.listKey to message)
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) {
                told = told + (list.listKey to tr("Couldn’t verify the request. Check with the sender before retrying."))
            } finally { leaving = "" }
        }
    }

    LaunchedEffect(Unit) {
        work { Money.load(app); Subscriptions.load(app) }
        MoneyWorker.sync(app)
        if (detect) MoneyWorker.scanNow(app)
    }
    LaunchedEffect(items) { if (items != null) idle = withContext(Dispatchers.IO) { Usage.idleDays(app, items) } }

    var section by remember { mutableIntStateOf(0) }
    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Text("Subscriptions & bills", Modifier.padding(vertical = 12.dp).asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        ScrollableTabRow(selectedTabIndex = section, edgePadding = 0.dp) {
            listOf("Overview", "Review", "Mailing lists", "Settings").forEachIndexed { index, label ->
                Tab(section == index, { section = index }, text = { Text(label) })
            }
        }
        if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
        if (state.scanNote.isNotEmpty()) Text("Could not read: ${state.scanNote}", color = MaterialTheme.colorScheme.error)
        key(section) {
            LazyColumn(Modifier.fillMaxWidth().weight(1f), verticalArrangement = Arrangement.spacedBy(10.dp),
                contentPadding = PaddingValues(vertical = 16.dp)) {
                item {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (section == 3) {
                            Row(Modifier.fillMaxWidth().toggleRow(detect) { on ->
                                Subscriptions.enable(app, on); detect = on; MoneyWorker.sync(app); if (on) MoneyWorker.scanNow(app)
                            }, verticalAlignment = Alignment.CenterVertically) {
                                Text("Find them automatically", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                                Switch(checked = detect, onCheckedChange = null)
                            }
                            Text("Reads your connected email, texts where allowed, payment notifications and Google Play's subscription page when you open it. It stays on this phone. ShieldLark never pays or moves money.", style = MaterialTheme.typography.bodySmall)
                        }
                        if (section != 2) FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Button({ addNew = true }) { Text("Add manually") }
                            OutlinedButton({ if (!openSubscriptionRoute(ctx, CancelRoutes.PLAY, false)) error = "No browser opened. Open Google Play and choose Subscriptions." }) { Text("Google Play subscriptions") }
                        }
                    }
                }
                if (items != null && section < 2) {
                    val review = items.filter { it.status != Status.CANCELLED && it.status != Status.IGNORED &&
                        (!it.checked || it.next == null || it.next.estimated || it.price == null) }
                    if (section == 0) {
                        if (review.isNotEmpty()) item { TextButton({ section = 1 }) { Text("Review items") } }
                        item {
                            val totals = MoneyHub.totals(items)
                            Card(Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(12.dp)) {
                                    if (totals.byCurrency.isEmpty()) Text("Add a price and billing cycle to see totals.")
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
                        items(tips.take(2)) { tip ->
                            Card(Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(12.dp)) {
                                    Text(tip.title, fontWeight = FontWeight.SemiBold)
                                    Text(tip.evidence, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                        if (tips.size > 2) item { TextButton({ section = 1 }) { Text("More insights") } }
                        if (items.isEmpty()) item { Text("Connect email or add a subscription.") }
                    } else {
                        val more = MoneyHub.suggestions(items, today, idle).drop(2)
                        items(more) { tip ->
                            Text(tip.title, fontWeight = FontWeight.SemiBold)
                            Text(tip.evidence, style = MaterialTheme.typography.bodySmall)
                        }
                        if (review.isEmpty() && more.isEmpty()) item { Text("Nothing to review.") }
                    }
                    items(if (section == 0) items else review, key = { it.key }) { item ->
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(raw(item.name), fontWeight = FontWeight.Bold)
                                Text((item.price?.let { MoneyText.format(it, item.currency) } ?: "price unknown") + " · " + item.cycle.label)
                                val next = item.next
                                if (next != null) {
                                    Text(next.kind.label + " " + next.date + if (next.estimated) " (estimated)" else "")
                                }
                                if (item.statusNote.isNotEmpty()) Text(item.statusNote)
                                if (item.status == Status.NOT_CONFIRMED) Text("Not confirmed", color = MaterialTheme.colorScheme.error)
                                if (item.status == Status.CANCELLED) Text("Cancelled", fontWeight = FontWeight.SemiBold)
                                var expanded by remember(item.key) { mutableStateOf(false) }
                                FlowRow {
                                    TextButton({ editing = item }) { Text(if (next == null && item.status != Status.CANCELLED) "Add date" else if (item.checked) "Edit" else "Check") }
                                    if (item.status != Status.CANCELLED) TextButton({ cancelling = item }) { Text("Manage cancellation") }
                                    TextButton({ expanded = !expanded }, Modifier.expands(expanded)) {
                                        Text(if (expanded) "Hide details" else "Details")
                                    }
                                }
                                if (expanded) {
                                    if (next != null) Text("Date from: ${next.source}", style = MaterialTheme.typography.bodySmall)
                                    if (item.priceSource.isNotEmpty()) Text("Price from: ${item.priceSource}", style = MaterialTheme.typography.bodySmall)
                                    if (item.cycleSource.isNotEmpty()) Text("Cycle from: ${item.cycleSource}", style = MaterialTheme.typography.bodySmall)
                                    item.rows.filter { it.source == "Connected email" }.distinctBy { it.sender to it.mailbox }.forEach { notice ->
                                        Text(raw("From: " + notice.sender.ifBlank { "Sender unavailable" }), style = MaterialTheme.typography.bodySmall)
                                        Text(raw("Received in: " + notice.mailbox.ifBlank { "Mailbox unavailable" }), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                                    }
                                    item.rows.lastOrNull { it.quote.isNotEmpty() }?.let { Text(raw("“${it.quote}”"), style = MaterialTheme.typography.bodySmall) }
                                    FlowRow {
                                        if (item.status == Status.IGNORED) TextButton({ work { Money.mark(app, item.key) { it.copy(ignored = false) } } }) { Text("Show again") }
                                        else TextButton({ work { Money.mark(app, item.key) { it.copy(ignored = true) } } }) { Text("Hide") }
                                        TextButton({ forgetting = item }) { Text("Remove") }
                                    }
                                }
                            }
                        }
                    }
                }
                if (section == 2 && state.lists.isEmpty()) item { Text("No mailing lists found.") }
                if (section == 2 && state.lists.isNotEmpty()) {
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
                                    val lastRequest = maxOf(list.done, list.userFinished)
                                    val opened = list.asked.isNotBlank() && list.asked >= lastRequest
                                    val page = Unsubscriber.web(list)
                                    val draft = Unsubscriber.draft(list)
                                    val idleMail = leaving.isEmpty()
                                    val notice = told[list.listKey]
                                    if (notice != null) Text(raw(notice), Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
                                    else if (opened) Text("Finish with the sender, then confirm here.")
                                    else if (still) Text("Mail is still arriving. Try another option.")
                                    else if (lastRequest.isNotEmpty()) {
                                        Text(raw(tr(if (list.userFinished > list.done) "You reported completion" else "Request sent") + " · " + lastRequest))
                                    }
                                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        if (lastRequest.isEmpty() || still) Button({ unsubscribe(list) }, enabled = idleMail) {
                                            Text(if (leaving == list.listKey) "Unsubscribing..." else "Unsubscribe")
                                        }
                                        if (opened) TextButton({
                                            work {
                                                Money.update(app) { state ->
                                                    state.copy(lists = state.lists.map {
                                                        if (it.listKey == list.listKey && it.asked == list.asked)
                                                            it.copy(userFinished = today.toString(), asked = "") else it
                                                    })
                                                }
                                            }
                                            told = told - list.listKey
                                        }, enabled = idleMail) { Text("I finished with the sender") }
                                    }
                                    if (list.listKey !in unsafeLists && (opened || notice != null || lastRequest.isNotBlank())) {
                                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            if (page != null) TextButton({ unsubscribe(list, manual = page) }, enabled = idleMail) {
                                                Text("Open unsubscribe page")
                                            }
                                            if (draft != null) TextButton({ unsubscribe(list, manual = draft) }, enabled = idleMail) {
                                                Text("Open email draft")
                                            }
                                        }
                                    }
                                }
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
                Text("Review this email from the sender. Send only an unsubscribe request.")
                Text(raw(Unsubscriber.shown(letter)), style = MaterialTheme.typography.bodyMedium)
            }
        }, confirmButton = {
            TextButton({
                sending = null
                unsubscribe(list, approved = letter)
            }) { Text("Send") }
        }, dismissButton = { TextButton({ sending = null }) { Text("Do not send") } })
    }

    cancelling?.let { item ->
        val routes = remember(item) { CancelRoutes.forItem(item) }
        var byEmail by remember(item.key) { mutableStateOf(false) }
        var recipient by remember(item.key) { mutableStateOf(routes.firstOrNull { it.email }?.recipient.orEmpty()) }
        var message by remember(item.key) { mutableStateOf("") }
        fun launch(uri: String, email: Boolean) {
            if (!openSubscriptionRoute(ctx, uri, email)) {
                message = if (email) "No email app opened. Try the billing provider instead."
                    else "No browser opened. Use the provider’s app or choose another option."
                return
            }
            message = if (email) "Draft opened. Review and send it, then wait for confirmation."
                else "Finish with your billing provider. Check for a confirmation."
            work { Money.mark(app, item.key) { it.copy(cancelAsked = today.toString()) } }
        }
        AlertDialog(onDismissRequest = { cancelling = null }, title = { Text(raw(item.name)) }, text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Choose who bills you. Finish cancellation there.")
                if (message.isNotEmpty()) Text(message, Modifier.announced(), fontWeight = FontWeight.SemiBold)
                routes.filterNot { it.email }.forEach { route ->
                    OutlinedButton({ launch(route.uri, false) }, Modifier.fillMaxWidth()) { Text(route.label) }
                }
                TextButton({ byEmail = !byEmail }) { Text("Request by email") }
                if (byEmail) {
                    OutlinedTextField(recipient, { recipient = it.take(254) }, label = { Text("Provider email") },
                        singleLine = true, modifier = Modifier.fillMaxWidth())
                    Text("Check the address against your bill. A draft still needs to be sent.", style = MaterialTheme.typography.bodySmall)
                    Button({ launch(CancelRoutes.draft(item.name, recipient.trim()), true) },
                        enabled = CancelRoutes.validRecipient(recipient.trim())) { Text("Open email draft") }
                }
                if (MoneyAgent.ready(app)) {
                    TextButton({
                        MoneyAgent.start(app, CancelRoutes.task(item.name))
                        message = "Check the assistant notification. You make the final choice."
                    }) { Text("Let the assistant take me there") }
                }
                TextButton({ work { Money.mark(app, item.key) { it.copy(sawConfirmation = today.toString()) } }; cancelling = null }) { Text("I saw the cancellation confirmation") }
            }
        }, confirmButton = { TextButton({ cancelling = null }) { Text("Close") } })
    }
    forgetting?.let { item ->
        AlertDialog(onDismissRequest = { forgetting = null }, title = { Text("Remove this record?") },
            text = { Text("This removes it from ShieldLark only. It does not cancel anything.") },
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
