@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class, androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.vault.docs

import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CalendarMonth
import androidx.compose.material.icons.outlined.Event
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.announced
import app.vigil.security.ui.toggleRow
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultItem
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/** A date field with a calendar. Typing still works; under it stands how Vigil reads what was typed, or a question when it could mean two dates. */
@Composable
internal fun ExpiryField(value: String, label: String, onChange: (String) -> Unit) {
    var picking by remember { mutableStateOf(false) }
    val read = remember(value) { DocDates.read(value) }
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        OutlinedTextField(value, onChange, Modifier.fillMaxWidth(), label = { Text(label) }, singleLine = true,
            trailingIcon = { IconButton({ picking = true }) { Icon(Icons.Outlined.CalendarMonth, "Pick the date") } },
            supportingText = when {
                value.isBlank() -> { { Text("Month, day, year. Or tap the calendar.") } }
                read is DocDates.Read.On -> { { Text(if (read.wholeMonth) "The end of ${DocDates.show(read)}" else DocDates.show(read)) } }
                read is DocDates.Read.None -> { { Text("ShieldLark can't read this as a date, so it can't remind you.") } }
                else -> null
            })
        if (read is DocDates.Read.Unclear) WhichDate(read) { onChange(DocDates.store(it)) }
    }
    if (picking) {
        val start = (read as? DocDates.Read.On)?.date ?: (read as? DocDates.Read.Unclear)?.options?.first() ?: LocalDate.now()
        val year = LocalDate.now().year
        val state = rememberDatePickerState(initialSelectedDateMillis = start.toEpochDay() * DAY, yearRange = minOf(year - 20, start.year)..maxOf(year + 50, start.year))
        DatePickerDialog({ picking = false }, confirmButton = { TextButton({ state.selectedDateMillis?.let { onChange(DocDates.store(LocalDate.ofEpochDay(Math.floorDiv(it, DAY)))) }; picking = false }) { Text("OK") } },
            dismissButton = { TextButton({ picking = false }) { Text("Cancel") } }) { DatePicker(state) }
    }
}
private const val DAY = 86_400_000L

@Composable
private fun WhichDate(read: DocDates.Read.Unclear, onPick: (LocalDate) -> Unit) = Column(Modifier.fillMaxWidth().announced()) {
    Text("This date can be read two ways. Which one is right?", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) { read.options.forEach { d -> OutlinedButton({ onPick(d) }, Modifier.heightIn(min = 48.dp)) { Text(DocDates.show(d)) } } }
}

/** How the date of a saved item is shown. */
internal fun shownExpiry(item: VaultItem): String = (DocItems.expiry(item) as? DocDates.Read.On)?.takeIf { item.type != ItemType.CARD }?.let { tr(DocDates.show(it)) } ?: item.fields[DocItems.EXPIRY].orEmpty()

/** On an item's own screen: what is left, and its reminders. */
@Composable
internal fun ExpirySection(item: VaultItem) {
    if (item.fields[DocItems.EXPIRY].isNullOrBlank()) return
    val ctx = LocalContext.current
    var editing by remember { mutableStateOf(false) }
    val read = remember(item) { DocItems.expiry(item) }; val kind = DocItems.kind(item)
    fun save(edit: (VaultItem) -> VaultItem) { if (!VaultStore.change(item.id, edit)) Toast.makeText(ctx, tr(VaultStore.lastError ?: "Could not save"), Toast.LENGTH_LONG).show() }
    fun choose(v: String) = save { it.copy(fields = if (v.isEmpty()) it.fields - ReminderPlan.FIELD else it.fields + (ReminderPlan.FIELD to v)) }

    Spacer(Modifier.height(12.dp))
    SectionCard {
        when (read) {
            DocDates.Read.None -> Text("ShieldLark can't read the expiry as a date, so it can't remind you. Edit the item and pick the date.")
            is DocDates.Read.Unclear -> WhichDate(read) { d -> save { it.copy(fields = it.fields + (DocItems.EXPIRY to if (item.type == ItemType.CARD) "%02d/%02d".format(java.util.Locale.US, d.monthValue, d.year % 100) else DocDates.store(d))) } }
            is DocDates.Read.On -> {
                val left = ChronoUnit.DAYS.between(LocalDate.now(), read.date)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.Event, null); Spacer(Modifier.width(8.dp))
                    Text(ReminderPlan.left(left), fontWeight = FontWeight.SemiBold, color = if (left < 0) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                }
                val leads = ReminderPlan.leads(item.fields[ReminderPlan.FIELD], kind)
                Row(Modifier.fillMaxWidth().toggleRow(leads != null) { choose(if (it) "" else ReminderPlan.OFF) }.heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("Remind me", Modifier.weight(1f)); Switch(leads != null, null)
                }
                if (leads != null) {
                    Text("Before the date: ${leads.joinToString(", ") { tr(it.label) }}. Also on the day and once after.", style = MaterialTheme.typography.bodySmall)
                    if (!Prefs.expiryReminders) Text("Document reminders are off in the vault's settings, so none will come.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    else if (!Notifier.canNotify(ctx)) Text("Notifications are off for ShieldLark on this phone, so no reminder can show. The vault still lists it here.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    TextButton({ editing = true }) { Text("Change the times") }
                }
            }
        }
    }
    if (editing) TimesDialog(ReminderPlan.leads(item.fields[ReminderPlan.FIELD], kind).orEmpty(), ReminderPlan.usual(kind), onSave = { choose(it); editing = false }) { editing = false }
}

@Composable
private fun TimesDialog(now: List<Lead>, usual: List<Lead>, onSave: (String) -> Unit, onClose: () -> Unit) {
    var picked by remember { mutableStateOf(now.toSet()) }
    var own by remember { mutableStateOf("") }
    val all = (listOf(Lead(9, 0), Lead(6, 0), Lead(3, 0), Lead(0, 60), Lead(0, 30), Lead(0, 14), Lead(0, 7), Lead(0, 1)) + usual + picked).distinct().sortedByDescending { it.months * 31 + it.days }
    AlertDialog(onClose, title = { Text("When to remind") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) { all.forEach { l -> FilterChip(l in picked, { picked = if (l in picked) picked - l else picked + l }, { Text("${l.label} before") }) } }
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(own, { v -> own = v.filter(Char::isDigit).take(3) }, Modifier.weight(1f), label = { Text("Other number of days") }, singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                TextButton({ Lead.of(own)?.let { picked = picked + it; own = "" } }, enabled = Lead.of(own) != null) { Text("Add") }
            }
            Text("A reminder on the day and one after it always come. To get none, turn off Remind me.", style = MaterialTheme.typography.bodySmall)
        }
    }, confirmButton = { TextButton({ onSave(if (picked == usual.toSet()) "" else ReminderPlan.choice(picked.toList())) }, enabled = picked.isNotEmpty()) { Text("Save") } },
        dismissButton = { TextButton(onClose) { Text("Cancel") } })
}

/** At the top of the vault's list: the next three dates, and dates Vigil has to ask about. */
@Composable
internal fun ExpiringSoonCard(items: List<VaultItem>, onOpen: (VaultItem) -> Unit) {
    val soon = remember(items, LocalDate.now()) { DocItems.soon(items, LocalDate.now()) }
    var all by remember { mutableStateOf(false) }
    if (soon.isEmpty()) return
    val dated = soon.filter { it.days != null }; val unclear = soon.filter { it.days == null }
    Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
        SectionCard(if (dated.isEmpty()) "Check a date" else "Expiring soon") {
            (if (all) dated else dated.take(3)).forEach { s -> Line(s.item, ReminderPlan.left(s.days!!), s.days < 0) { onOpen(s.item) } }
            (if (all) unclear else unclear.take(1)).forEach { s -> Line(s.item, "This date can be read two ways. Tap to say which is right.", true) { onOpen(s.item) } }
            val hidden = soon.size - minOf(3, dated.size) - minOf(1, unclear.size)
            if (hidden > 0 || all) TextButton({ all = !all }) { Text(if (all) "Show less" else "Show $hidden more") }
        }
    }
}
@Composable
private fun Line(item: VaultItem, text: String, alarm: Boolean, onClick: () -> Unit) = Column(Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onClick).heightIn(min = 48.dp).padding(vertical = 4.dp)) {
    Text(raw(item.title), fontWeight = FontWeight.Medium)
    Text(text, style = MaterialTheme.typography.bodySmall, color = if (alarm) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
}

/** The kind of an ID document in its edit form. */
@Composable
internal fun DocKindChips(fields: MutableMap<String, String>) = FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
    listOf(DocKind.PASSPORT, DocKind.LICENSE, DocKind.ID, DocKind.INSURANCE, DocKind.OTHER).forEach { k -> FilterChip(fields[DocItems.KIND] == k.key, { fields[DocItems.KIND] = k.key }, { Text(k.label) }) }
}

/** The one switch for all document reminders, in the vault's settings. */
@Composable
internal fun RemindersSwitch() {
    val ctx = LocalContext.current
    var on by remember { mutableStateOf(Prefs.expiryReminders) }
    ListItem({ Text("Document reminders") }, Modifier.toggleRow(on) { on = it; ExpiryReminders.switch(ctx, it) },
        supportingContent = { Text("Tells you before an ID, insurance or card expires, also while the vault is locked. The notification names only the kind, such as passport.") },
        leadingContent = { Icon(Icons.Outlined.Event, null) }, trailingContent = { Switch(on, null) })
}

/** A reminder that was tapped, by its scrambled id. */
internal object ReminderTap {
    var id by mutableStateOf<String?>(null)
    /** From an intent any app can send: only something shaped like an id is kept, and it opens nothing before the vault is unlocked. */
    fun from(route: String) { if (route.startsWith("vault/")) id = route.substringAfter('/').takeIf { Regex("[0-9a-f]{24}").matches(it) } }
}

/** Opens the item a reminder or a finished scan points to, once the vault shows its list. [busy]: a form is open and must not be lost. */
@Composable
internal fun OpenPointedItem(items: List<VaultItem>, busy: Boolean, open: (VaultItem) -> Unit) {
    val ctx = LocalContext.current
    LaunchedEffect(DocScan.openItem, items, busy) {
        val id = DocScan.openItem ?: return@LaunchedEffect
        if (busy) return@LaunchedEffect
        items.firstOrNull { it.id == id }?.let(open); DocScan.openItem = null
    }
    LaunchedEffect(ReminderTap.id, items, busy) {
        val tapped = ReminderTap.id ?: return@LaunchedEffect
        if (busy) return@LaunchedEffect
        val found = withContext(Dispatchers.IO) { runCatching { ExpiryReminders.itemFor(ctx, tapped, items) } }
        val id = found.getOrNull()
        val item = items.firstOrNull { it.id == id }
        ReminderTap.id = null
        if (item != null) open(item) else Toast.makeText(ctx, tr(if (found.isSuccess) "That document is no longer in the vault." else "ShieldLark could not tell which document this was. Look under Expiring soon."), Toast.LENGTH_LONG).show()
    }
}
