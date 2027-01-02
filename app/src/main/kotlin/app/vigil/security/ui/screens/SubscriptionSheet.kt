@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.money.MoneyText
import app.vigil.security.i18n.raw
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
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
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.vigil.security.ai.*
import app.vigil.security.core.Prefs
import app.vigil.security.license.Licensing
import java.time.LocalDate
import kotlinx.coroutines.*
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.choiceRow
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SubscriptionSheet(close: () -> Unit, paste: () -> Unit, reminders: () -> Unit) {
    val ctx = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val rows by Subscriptions.items.collectAsStateWithLifecycle()
    var detect by remember { mutableStateOf(Subscriptions.enabled(ctx)) }
    var error by remember { mutableStateOf("") }
    var editing by remember { mutableStateOf<Subscription?>(null) }
    var deleting by remember { mutableStateOf<Subscription?>(null) }
    var working by remember { mutableStateOf(false) }
    val today = LocalDate.now()
    fun update(block: () -> Unit) {
        if (working) return
        working = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) { block() }
                editing = null
                deleting = null
                error = ""
            } catch (_: Exception) { error = "Could not update encrypted records. Check storage and try again." }
            finally { working = false }
        }
    }
    LaunchedEffect(Unit) { update { Subscriptions.load(ctx) } }
    ModalBottomSheet(onDismissRequest = close, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        var section by remember { mutableIntStateOf(0) }
        val dated = rows.filter { it.date.isNotBlank() }
        val undated = rows.filter { it.date.isBlank() }
        Column(Modifier.fillMaxWidth().navigationBarsPadding().padding(horizontal = 16.dp)) {
            Text("Subscriptions", Modifier.asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            TabRow(section, containerColor = androidx.compose.ui.graphics.Color.Transparent) {
                listOf("Dates", "Review", "Settings").forEachIndexed { index, label ->
                    Tab(section == index, { section = index }, text = { Text(label) })
                }
            }
            if (error.isNotEmpty()) Text(error, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error)
            key(section) {
                LazyColumn(Modifier.fillMaxWidth().weight(1f, fill = false),
                    verticalArrangement = Arrangement.spacedBy(10.dp), contentPadding = PaddingValues(vertical = 16.dp)) {
                    if (section == 2) item {
                        Row(modifier = Modifier.toggleRow(detect) { Subscriptions.enable(ctx, it); detect = it }, verticalAlignment = Alignment.CenterVertically) {
                            Text("Detect new notices", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                            Switch(checked = detect, onCheckedChange = null)
                        }
                        Text("Uses enabled SMS screening, app notifications and connected email on this phone. Stores suggested names and dates locally. Verify notices in the provider’s app.", style = MaterialTheme.typography.bodySmall)
                        if (detect && !Prefs.notifScreening) Text("Notification screening is switched off.", color = MaterialTheme.colorScheme.error)
                        if (detect && !Prefs.smsScreening) Text("SMS screening is switched off.", color = MaterialTheme.colorScheme.error)
                        TextButton(reminders) {
                            Text(if (BriefingWorker.enabled(ctx) && BriefingWorker.available(ctx)) "Daily reminders on · Manage" else "Set up daily reminders")
                        }
                        Text("Confirmed dates appear in your briefing during the week before they’re due. Billing and renewal dates do not prove access ends.", style = MaterialTheme.typography.bodySmall)
                    }
                    if (section != 2) {
                        item {
                            if (section == 0 && undated.isNotEmpty()) {
                                TextButton({ section = 1 }) { Text("Review missing dates") }
                            }
                            if (section == 1) Text("Check dates in the provider’s app.",
                                style = MaterialTheme.typography.bodyMedium)
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Button(onClick = paste) { Text("Paste notice") }
                                OutlinedButton({ editing = Subscription("", "", Milestone.END, "Manual") }, enabled = !working) { Text("Add manually") }
                                OutlinedButton({ close(); app.vigil.security.ui.EventNav.request.value = "subscriptions" }) { Text("Prices and totals") }
                            }
                        }
                        val visible = if (section == 0) dated.sortedWith(compareBy<Subscription> { it.days(today) < 0 }.thenBy { it.date })
                            else undated.sortedByDescending { it.seen }
                        if (visible.isEmpty() && !working) item {
                            Text(if (section == 0) "No dates saved yet." else "No undated notices to review.")
                        }
                        items(visible, key = { it.id }) { row ->
                            OutlinedCard(Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(raw(row.service), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                                    Text(if (row.confirmed) "Confirmed by you · ${row.source}" else "Review · ${row.source}", style = MaterialTheme.typography.labelMedium)
                                    row.price?.let { Text(raw(MoneyText.format(it, row.currency))) }
                                    if (row.date.isNotBlank() || row.cancelNotice || row.charged)
                                        Text(row.description(today).removePrefix(row.service + " · "))
                                    FlowRow {
                                        TextButton({ editing = row }, enabled = !working) {
                                            Text(if (row.date.isEmpty()) "Add date" else if (row.confirmed) "Edit" else "Review")
                                        }
                                        TextButton({ deleting = row }, enabled = !working) { Text(if (row.confirmed) "Remove" else "Dismiss") }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    editing?.let { original ->
        var name by remember(original.id) { mutableStateOf(original.service.takeUnless { it == SubscriptionDetector.UNKNOWN }.orEmpty()) }
        var date by remember(original.id) { mutableStateOf(original.date) }
        var kind by remember(original.id) { mutableStateOf(original.kind) }
        val valid = date.isEmpty() || runCatching { LocalDate.parse(date).year in 2000..2199 }.getOrDefault(false)
        AlertDialog(onDismissRequest = { editing = null }, title = { Text("Confirm subscription") }, text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Check your account with the provider before saving.")
                OutlinedTextField(name, { name = it.take(64) }, singleLine = true, label = { Text("Service") })
                OutlinedTextField(date, { date = it.trim().take(10) }, singleLine = true, label = { Text("Optional date · YYYY-MM-DD") }, isError = date.length == 10 && !valid)
                if (date.isBlank()) Text("No date means no reminders.") else Milestone.entries.forEach { option ->
                    Row(Modifier.fillMaxWidth().choiceRow(kind == option) { kind = option }, verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(kind == option, null, Modifier.padding(14.dp))
                        Text(option.label)
                    }
                }
                if (error.isNotBlank()) Text(error, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error)
            }
        }, confirmButton = {
            Button({ update { Subscriptions.confirm(ctx, original.copy(service = name.trim(), date = date, kind = kind)) } },
                enabled = !working && valid && name.isNotBlank() && name.trim() != SubscriptionDetector.UNKNOWN) { Text("Confirm") }
        }, dismissButton = { TextButton({ editing = null }) { Text("Cancel") } })
    }
    deleting?.let { row ->
        AlertDialog(onDismissRequest = { deleting = null }, title = { Text("Remove this date?") },
            text = { Text("${row.description(today)}\nThis removes the local record only. It does not cancel the subscription.") },
            confirmButton = { TextButton({ update { Subscriptions.remove(ctx, row.id) } }, enabled = !working) { Text("Remove") } },
            dismissButton = { TextButton({ deleting = null }) { Text("Cancel") } })
    }
}
