@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.payment

import app.vigil.security.i18n.raw
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.ContactsContract
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Sms
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import app.vigil.security.i18n.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.vigil.security.callerid.CallerId
import app.vigil.security.core.Severity
import app.vigil.security.screening.NumberIntel
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.FeatureToggleRow
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.SeverityChip
import com.google.i18n.phonenumbers.PhoneNumberUtil
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.toggleRow
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced
import app.vigil.security.ui.expands
import app.vigil.security.core.Prefs
import app.vigil.security.ui.screens.hasPerm
import app.vigil.security.overlay.OverlayGuard

/** One way to be paid, as offered in the "add an account" menu. */
private class DestChoice(val label: String, val type: DestType, val service: String, val hint: String, val keyboard: KeyboardType)

private val DEST_CHOICES = listOf(
    DestChoice("Phone number (Zelle, MoMo, M-Pesa)", DestType.PHONE_WALLET, "", "The number money is sent to", KeyboardType.Phone),
    DestChoice("Cash App \$cashtag", DestType.CASHTAG, "", "\$name", KeyboardType.Text),
    DestChoice("Venmo username", DestType.HANDLE, "venmo", "@name", KeyboardType.Text),
    DestChoice("PayPal.Me name", DestType.HANDLE, "paypal", "paypal.me/name", KeyboardType.Text),
    DestChoice("Email for PayPal or Zelle", DestType.PAY_EMAIL, "", "name@example.com", KeyboardType.Email),
    DestChoice("Bank account number", DestType.BANK_ACCOUNT, "", "The full account number", KeyboardType.Number),
    DestChoice("IBAN", DestType.IBAN, "", "The full IBAN", KeyboardType.Text),
    DestChoice("Till, paybill or merchant number", DestType.MERCHANT_CODE, "", "The number you pay to", KeyboardType.Number),
    DestChoice("Crypto wallet address", DestType.CRYPTO, "", "The full address", KeyboardType.Text),
    DestChoice("Payment link", DestType.PAYMENT_LINK, "", "The link you pay through", KeyboardType.Uri),
)

/** What is being typed while a payee is added or edited. Nothing here is saved until "Save". */
private class PayeeDraft(val id: String?, name: String, relationship: Relationship?, phones: List<String>, val existing: List<KnownDestination>, val legacyHint: String) {
    var name by mutableStateOf(name)
    var relationship by mutableStateOf(relationship)
    val phones = mutableStateListOf<String>().apply { addAll(phones.ifEmpty { listOf("") }) }
    val keep = mutableStateListOf<String>().apply { addAll(existing.map { it.id }) }
    val added = mutableStateListOf<Pair<Destination, String>>()
}

private fun draftFor(p: TrustedPayee) = PayeeDraft(p.id, p.name, Relationship.entries.firstOrNull { it.name == p.relationship }, p.phones, p.destinations, p.accountHint)

private fun dial(ctx: Context, number: String) {
    // Opens the phone's dialer with the number filled in. The person presses call themselves.
    runCatching { ctx.startActivity(Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + Uri.encode(number))).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
}

/** "+1 212-555-0147" instead of "+12125550147", when the number has its country code. */
private fun pretty(number: String): String = if (!number.startsWith("+")) number else runCatching {
    val util = PhoneNumberUtil.getInstance()
    util.format(util.parse(number, null), PhoneNumberUtil.PhoneNumberFormat.INTERNATIONAL)
}.getOrDefault(number)

private fun whenText(ts: Long): String = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(ts))

private fun leftText(ms: Long): String {
    val minutes = (ms + 59_999L) / 60_000L
    return if (minutes >= 60) "${(minutes + 30) / 60} h" else "$minutes min"
}

/**
 * Trusted payees and call-back checks. Open checks come first: who claims what, the words that triggered it, and one
 * large button that calls the number saved before the message arrived. Below that the people this person pays, a
 * short explanation, and settings. Everything shown comes from [PaymentGuard]; an empty list says so.
 */
@Composable
fun TrustedPayeesScreen(onBack: () -> Unit = {}) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val payees by PaymentGuard.payees.collectAsState()
    val cases by PaymentGuard.cases.collectAsState()
    var draft by remember { mutableStateOf<PayeeDraft?>(null) }
    var checking by remember { mutableStateOf<String?>(null) }
    var confirming by remember { mutableStateOf<VerificationCase?>(null) }
    var scamClosed by remember { mutableStateOf<VerificationCase?>(null) }
    var removing by remember { mutableStateOf<TrustedPayee?>(null) }
    var note by remember { mutableStateOf<String?>(null) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    // Keeps "extra checks for 21 h" and the call-back buttons current while the screen stays open.
    LaunchedEffect(Unit) { while (true) { delay(30_000); now = System.currentTimeMillis() } }

    // The system contact picker hands back one number the person chose. It needs no Contacts permission.
    var pickFor by remember { mutableStateOf("add") }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val uri = res.data?.data
        if (res.resultCode != Activity.RESULT_OK || uri == null) return@rememberLauncherForActivityResult
        val picked = runCatching {
            ctx.contentResolver.query(uri, arrayOf(ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME, ContactsContract.CommonDataKinds.Phone.NUMBER), null, null, null)
                ?.use { c -> if (c.moveToFirst()) (c.getString(0).orEmpty() to c.getString(1).orEmpty()) else null }
        }.getOrNull()
        when {
            picked == null || picked.second.isBlank() -> note = "That contact has no phone number."
            pickFor == "call" -> dial(ctx, picked.second)
            else -> draft = PayeeDraft(null, picked.first, null, listOf(picked.second), emptyList(), "")
        }
    }
    fun pick(purpose: String) {
        pickFor = purpose
        runCatching { picker.launch(Intent(Intent.ACTION_PICK, ContactsContract.CommonDataKinds.Phone.CONTENT_URI)) }
            .onFailure { note = "No contacts app was found. Add the person by hand instead." }
    }

    BackHandler(enabled = draft != null) { draft = null }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = { if (draft != null) draft = null else onBack() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") }
            Text(if (draft == null) "Trusted payees" else if (draft?.id == null) "Add a trusted payee" else "Edit payee",
                style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }

        val editing = draft
        if (editing != null) {
            PayeeEditor(editing, onCancel = { draft = null }, onSave = { d ->
                scope.launch(Dispatchers.IO) {
                    val phones = d.phones.filter { it.isNotBlank() }
                    if (d.id == null) PaymentGuard.addTrustedPayee(d.name, d.relationship, phones, d.added.toList())
                    else PaymentGuard.editPayee(d.id, d.name, d.relationship, phones, d.keep.toSet(), d.added.toList())
                }
                note = null
                draft = null
            })
            return@Column
        }

        var sms by remember { mutableStateOf(false) }
        var previews by remember { mutableStateOf(false) }
        androidx.lifecycle.compose.LifecycleEventEffect(androidx.lifecycle.Lifecycle.Event.ON_RESUME) {
            sms = Prefs.smsScreening && ctx.hasPerm(android.Manifest.permission.RECEIVE_SMS)
            previews = Prefs.notifScreening && OverlayGuard.isNotificationListenerEnabled(ctx)
        }
        SectionCard("Automatic social engineering checks") {
            Text(when {
                sms && previews -> "SMS and supported notifications"
                sms -> "SMS only · Notification screening off"
                previews -> "Supported notifications only · SMS screening off"
                else -> "SMS and notification screening off"
            }, style = MaterialTheme.typography.bodyMedium)
            if (!sms || !previews) TextButton({ app.vigil.security.ui.EventNav.request.value = "screening" }) {
                Text("Screening settings")
            }
        }
        if (PaymentGuard.storageError) Text("ShieldLark could not open its saved payees on this phone. Changes you make now may not be kept.",
            color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        note?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall) }

        if (payees.isNotEmpty()) SectionCard("Verify an invoice or message") {
            Text("Choose the supplier you expected to pay. Compare the full account before sending money.")
            payees.forEach { p ->
                OutlinedButton({ checking = p.id }) { Text(raw("Check ${p.name}")) }
            }
        }
        val insights = remember(cases, payees, now) {
            payees.mapNotNull { p -> PaymentReview.changes(cases, p.id, now).takeIf { it.isNotEmpty() }?.let { p.name to it } }
        }
        if (insights.isNotEmpty()) SectionCard("Changes across conversations") {
            Text("Based on recent payment checks for the same payee. These patterns cannot identify the sender.")
            insights.forEach { (name, reasons) ->
                Text(raw(name), fontWeight = FontWeight.Bold)
                reasons.forEach { Bullet(it) }
            }
        }

        // ---- Open checks ----
        val open = cases.filter { it.open }
        if (open.isEmpty()) {
            SectionCard("Check before you pay") {
                Text("No payments need review.",
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        } else {
            Text("Check before you pay", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            open.forEach { c ->
                CaseCard(c, payees, now, onPickAndCall = { pick("call") }, onConfirmed = { confirming = c }, onScam = {
                    scope.launch(Dispatchers.IO) { PaymentGuard.markScam(c.id)?.let { closed -> withContext(Dispatchers.Main) { scamClosed = closed } } }
                })
            }
        }

        // ---- Payees ----
        SectionCard("People you pay") {
            if (payees.isEmpty()) {
                Text("Save a number you already trust for callbacks.",
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else payees.forEachIndexed { i, p ->
                if (i > 0) HorizontalDivider()
                PayeeRow(p, now, onEdit = { draft = draftFor(p) }, onRemove = { removing = p })
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Button(onClick = { pick("add") }) { Text("Add from contacts") }
                OutlinedButton(onClick = { draft = PayeeDraft(null, "", null, emptyList(), emptyList(), "") }) { Text("Add by hand") }
            }
        }

        var settingsOpen by remember { mutableStateOf(false) }
        TextButton({ settingsOpen = !settingsOpen }, Modifier.expands(settingsOpen)) {
            Text(if (settingsOpen) "Hide settings" else "Payment settings")
        }
        if (settingsOpen) SectionCard("Settings") { PayeeSettings(scope) }

        // ---- History ----
        val closed = cases.filter { !it.open }
        if (closed.isNotEmpty()) SectionCard("Recent checks and callback receipts") {
            Text("Self-reported outcomes. Closed checks are kept for up to 30 days.")
            closed.forEach { c ->
                val outcome = when (c.status) {
                    CaseStatus.VERIFIED.name -> "Confirmed by a call"
                    CaseStatus.SCAM.name -> "Marked as a scam"
                    else -> "Closed after a week with no answer"
                }
                Column(Modifier.padding(vertical = 2.dp)) {
                    Text(c.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                    CallbackHistory(c)
                    Text("$outcome · ${whenText(c.closedAt)}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }

    checking?.let { id ->
        payees.firstOrNull { it.id == id }?.let { p ->
            InvoiceCheck(p, { checking = null }) { message ->
                checking = null
                note = message
            }
        }
    }
    confirming?.let { c ->
        val p = payees.firstOrNull { it.id == c.payeeId }
        CallbackDialog(c, p, now, { confirming = null }) { number, answer, keep ->
            confirming = null
            scope.launch {
                val saved = withContext(Dispatchers.IO) { PaymentGuard.recordCallback(c, number, answer, keep) }
                note = when {
                    !saved -> "This request or number changed. Review the latest details before recording a call."
                    PaymentGuard.storageError -> "Storage unavailable. This receipt may not survive a restart."
                    else -> "Callback recorded · $answer"
                }
            }
        }
    }

    scamClosed?.let { c ->
        val stranger = c.senderIsPhone && !c.senderKnown
        var blocked by remember(c.id) { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { scamClosed = null },
            title = { Text("Marked as a scam") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Don't send money or codes, and don't reply. If you already paid, call your bank or mobile money provider now and ask them to stop it.")
                    if (stranger) Text("ShieldLark will treat any new message from this number as High risk.")
                    else if (!c.manual) Text("The message came from someone you know, so their phone or account may have been taken over. Tell them, on the number you saved.")
                    Text("In the US you can report it at ReportFraud.ftc.gov.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (stranger && blocked) Text("Calls from ${c.sender} are now blocked.", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = { TextButton(onClick = { scamClosed = null }) { Text("Done") } },
            dismissButton = {
                if (stranger && !blocked && app.vigil.security.screening.PhoneNumbers.canBlock(c.sender)) TextButton(onClick = { runCatching { NumberIntel.block(c.sender) }; blocked = true }) { Text("Block this number") }
            },
        )
    }

    // ---- Remove a payee ----
    removing?.let { p ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text("Remove ${p.name}?") },
            text = { Text("ShieldLark will forget their saved numbers and accounts, and will no longer check messages that use their name.") },
            confirmButton = {
                TextButton(onClick = { scope.launch(Dispatchers.IO) { PaymentGuard.removePayee(p.id) }; removing = null }) { Text("Remove") }
            },
            dismissButton = { TextButton(onClick = { removing = null }) { Text("Keep") } },
        )
    }
}

@Composable
private fun CaseCard(c: VerificationCase, payees: List<TrustedPayee>, now: Long, onPickAndCall: () -> Unit, onConfirmed: () -> Unit, onScam: () -> Unit) {
    val ctx = LocalContext.current
    // A saved contact's name, when the phone allows Vigil to read contacts; otherwise the number is shown as it is.
    val contactName = remember(c.sender) { if (c.senderIsPhone) runCatching { CallerId.contactName(ctx, c.sender) }.getOrNull() else null }
    val hasSafeWord = PaymentGuard.hasSafeWord
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            SeverityChip(if (c.alert) Severity.HIGH else Severity.MEDIUM, if (c.alert) "High risk" else "Check first")
            Spacer(Modifier.weight(1f))
            Text(whenText(c.updatedAt), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(c.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.Sms, contentDescription = null, modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.width(6.dp))
            val from = c.sender.ifBlank { "an unknown sender" }
            Text(if (c.manual) c.channels.joinToString(" · ") else "From ${if (contactName != null) "$contactName ($from)" else from} · ${c.channel}" + if (c.asks > 1) " · ${c.asks} messages" else "",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        var expanded by remember(c.id) { mutableStateOf(false) }
        c.reasons.take(1).forEach { Bullet(it) }
        if (c.reasons.size > 1 || c.quotes.isNotEmpty()) {
            TextButton({ expanded = !expanded }, Modifier.expands(expanded)) {
                Text(if (expanded) "Hide details" else "Details")
            }
        }
        if (expanded) c.reasons.drop(1).forEach { Bullet(it) }
        CallbackHistory(c)
        if (expanded && c.quotes.isNotEmpty()) {
            Text("They wrote", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold)
            c.quotes.forEach { Text("\u201C$it\u201D", style = MaterialTheme.typography.bodyMedium, fontStyle = FontStyle.Italic) }
        }

        // Who to call: the payee the message is about, on numbers saved before the last day. Never the message's number.
        val targets = (listOfNotNull(payees.firstOrNull { it.id == c.payeeId }) + payees.filter { it.id in c.candidatePayeeIds }).distinctBy { it.id }.take(3)
        targets.forEach { p ->
            val numbers = p.callbackPhones(now)
            if (numbers.isEmpty()) {
                Text("No number older than 24 hours is saved for ${p.name}. Reach them in person, or through someone you both know.",
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
            } else numbers.take(2).forEach { n ->
                Button(onClick = { dial(ctx, n) }, modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
                    Icon(Icons.Filled.Call, contentDescription = null, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text("Call ${p.name} on the number you saved", fontWeight = FontWeight.SemiBold)
                        Text(raw(pretty(n)), style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
        if (targets.isEmpty()) {
            if (c.senderKnown && c.senderIsPhone) {
                Button(onClick = { dial(ctx, c.sender) }, modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
                    Icon(Icons.Filled.Call, contentDescription = null, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(10.dp))
                    Text("Call ${contactName ?: "them"} on the number in your contacts", fontWeight = FontWeight.SemiBold)
                }
            } else {
                Button(onClick = onPickAndCall, modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
                    Icon(Icons.Filled.Call, contentDescription = null, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(10.dp))
                    Text("Pick them in your contacts and call", fontWeight = FontWeight.SemiBold)
                }
            }
        }
        Text("Don't call or reply to a number from the message to check it.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (hasSafeWord) Text("Ask for your family safe word. Let them say it; don't say it first.", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)

        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            OutlinedButton(onClick = onConfirmed, modifier = Modifier.weight(1f)) { Text("Record callback") }
            OutlinedButton(onClick = onScam, modifier = Modifier.weight(1f),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text("It was a scam") }
        }
    }
}

@Composable
private fun PayeeRow(p: TrustedPayee, now: Long, onEdit: () -> Unit, onRemove: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(raw(p.name), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
            val relation = Relationship.entries.firstOrNull { it.name == p.relationship }?.label
            val numbers = when (p.phones.size) { 0 -> "no call-back number"; 1 -> "1 call-back number"; else -> "${p.phones.size} call-back numbers" }
            Text(listOfNotNull(relation, numbers).joinToString(" · "), style = MaterialTheme.typography.bodySmall,
                color = if (p.phones.isEmpty()) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
            p.destinations.take(4).forEach { Text(it.describe(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            if (p.destinations.size > 4) Text("and ${p.destinations.size - 4} more", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (p.accountHint.isNotBlank() && p.destinations.none { it.type == DestType.BANK_ACCOUNT.name })
                Text("Account ending ${p.accountHint} (a hint from an older version; add the full account to have it recognized)",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (p.coolingOff(now)) {
                SeverityChip(Severity.MEDIUM, "Extra checks for ${leftText(p.coolingOffLeftMs(now))}")
                Text("You changed these details recently. Until then, any request to pay ${p.name} gets a High risk check, and newly added numbers are not used for call-backs.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        IconButton(onClick = onEdit) { Icon(Icons.Outlined.Edit, contentDescription = "Edit ${p.name}") }
        IconButton(onClick = onRemove) { Icon(Icons.Outlined.Delete, contentDescription = "Remove ${p.name}") }
    }
}

@Composable
private fun PayeeEditor(d: PayeeDraft, onCancel: () -> Unit, onSave: (PayeeDraft) -> Unit) {
    var relationOpen by remember { mutableStateOf(false) }
    var typeOpen by remember { mutableStateOf(false) }
    var choice by remember { mutableStateOf(DEST_CHOICES.first()) }
    var value by remember { mutableStateOf("") }
    var label by remember { mutableStateOf("") }
    var valueError by remember { mutableStateOf<String?>(null) }

    Text("Enter details you already trust: a number you have called them on, an account you have paid before. Don't copy them from a message that just arrived.",
        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

    SectionCard("Who they are") {
        OutlinedTextField(d.name, { d.name = it.take(60) }, label = { Text("Name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Box {
            OutlinedButton(onClick = { relationOpen = true }) { Text(d.relationship?.label ?: "Choose who they are to you") }
            DropdownMenu(expanded = relationOpen, onDismissRequest = { relationOpen = false }) {
                Relationship.entries.forEach { r -> DropdownMenuItem(text = { Text(r.label) }, onClick = { d.relationship = r; relationOpen = false }) }
            }
        }
        Text("This lets ShieldLark link a message like \"Hi mom, new number\" or \"this is your landlord\" to the right person.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

    SectionCard("Numbers you can call them on") {
        d.phones.forEachIndexed { i, number ->
            val bad = number.isNotBlank() && !PaymentGuard.validPhone(number)
            val badNote: (@Composable () -> Unit)? = if (bad) { { Text("That doesn't look like a phone number.") } } else null
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(number, { d.phones[i] = it.take(24) }, label = { Text(if (i == 0) "Phone number" else "Another number") }, singleLine = true,
                    isError = bad, supportingText = badNote,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone), modifier = Modifier.weight(1f))
                if (d.phones.size > 1) IconButton(onClick = { d.phones.removeAt(i) }) { Icon(Icons.Outlined.Close, contentDescription = "Remove this number") }
            }
        }
        if (d.phones.size < 4) TextButton(onClick = { d.phones.add("") }) { Text("Add another number") }
        Text("ShieldLark offers these numbers when a message needs checking. Include the country code (+1, +233...) for anyone abroad.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

    SectionCard("Where you pay them") {
        val kept = d.existing.filter { it.id in d.keep }
        if (kept.isEmpty() && d.added.isEmpty()) Text("Nothing saved yet. This part is optional: without it, any place this person asks to be paid counts as new.",
            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        kept.forEach { k ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(k.describe(), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                IconButton(onClick = { d.keep.remove(k.id) }) { Icon(Icons.Outlined.Close, contentDescription = "Remove ${k.describe()}") }
            }
        }
        d.added.forEachIndexed { i, (dest, name) ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(dest.describe().replaceFirstChar { it.uppercase() } + (if (name.isBlank()) "" else " ($name)") + " · new", Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                IconButton(onClick = { d.added.removeAt(i) }) { Icon(Icons.Outlined.Close, contentDescription = "Remove") }
            }
        }
        if (d.legacyHint.isNotBlank() && kept.none { it.type == DestType.BANK_ACCOUNT.name })
            Text("An older version saved only \"account ending ${d.legacyHint}\". Add the full account number below so ShieldLark can recognize it.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        HorizontalDivider()
        Box {
            OutlinedButton(onClick = { typeOpen = true }) { Text(choice.label) }
            DropdownMenu(expanded = typeOpen, onDismissRequest = { typeOpen = false }) {
                DEST_CHOICES.forEach { ch -> DropdownMenuItem(text = { Text(ch.label) }, onClick = { choice = ch; typeOpen = false; valueError = null }) }
            }
        }
        val shownError = valueError
        val errorNote: (@Composable () -> Unit)? = if (shownError != null) { { Text(shownError) } } else null
        OutlinedTextField(value, { value = it.take(120); valueError = null }, label = { Text(choice.hint) }, singleLine = true,
            isError = shownError != null, supportingText = errorNote,
            keyboardOptions = KeyboardOptions(keyboardType = choice.keyboard), modifier = Modifier.fillMaxWidth())
        OutlinedTextField(label, { label = it.take(40) }, label = { Text("Label (optional), for example \"Chase checking\"") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedButton(enabled = value.isNotBlank(), onClick = {
            val parsed = PaymentGuard.parseDestination(choice.type, value, choice.service.ifEmpty { "venmo" })
            if (parsed == null) valueError = "That doesn't look right for this kind of account. Check it and try again."
            else { d.added.add(parsed to label.trim()); value = ""; label = "" }
        }) { Text("Add this account") }
        Text("ShieldLark keeps only a scrambled fingerprint and the last 4 characters of each account. The full number is never stored.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

    val phones = d.phones.filter { it.isNotBlank() }
    val phonesOk = phones.isNotEmpty() && phones.all { PaymentGuard.validPhone(it) }
    if (d.id != null) Text("Changing the numbers or accounts starts 24 hours of extra checks for this person: any request to pay them is treated as High risk, and new numbers are not used for call-backs until then.",
        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    if (!phonesOk) Text("Add at least one phone number you can call them on.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
    if (value.isNotBlank()) Text("You typed an account but did not add it. Tap \"Add this account\" first, or clear the box.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Button(enabled = d.name.isNotBlank() && phonesOk && value.isBlank(), onClick = { onSave(d) }) { Text("Save") }
        OutlinedButton(onClick = onCancel) { Text("Cancel") }
    }
}

@Composable
private fun PayeeSettings(scope: CoroutineScope) {
    var on by remember { mutableStateOf(PaymentGuard.enabled) }
    var hasWord by remember { mutableStateOf(PaymentGuard.hasSafeWord) }
    var word by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    FeatureToggleRow(
        icon = Icons.Outlined.Sms,
        title = "Check messages for payment changes",
        subtitle = if (on) "On. Texts, chat notifications and emails ShieldLark already screens are checked on this phone." else "Off. Messages are not checked against your payees.",
        checked = on,
        onCheckedChange = { on = it; PaymentGuard.enabled = it },
    )
    HorizontalDivider()
    Text("Family safe word", fontWeight = FontWeight.SemiBold)
    Text(if (hasWord) "A safe word is set. ShieldLark keeps only a scrambled check of it and cannot show it to anyone. Open checks remind you to ask for it."
        else "Agree on a word only your family knows. If someone asks for money in a hurry, ask them for it. ShieldLark keeps only a scrambled check of the word, never the word itself.",
        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    OutlinedTextField(word, { word = it.take(60); result = null }, label = { Text(if (hasWord) "Type a word to check it" else "Safe word or phrase") }, singleLine = true, modifier = Modifier.fillMaxWidth())
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (hasWord) {
            OutlinedButton(enabled = word.isNotBlank() && !busy, onClick = {
                busy = true
                val typed = word
                // The check is slow on purpose (it is what protects the word), so it runs off the main thread.
                scope.launch(Dispatchers.Default) {
                    val ok = PaymentGuard.checkSafeWord(typed)
                    withContext(Dispatchers.Main) { result = if (ok) "That is your safe word." else "That is not your safe word."; busy = false }
                }
            }) { Text("Check") }
            TextButton(enabled = !busy, onClick = {
                scope.launch(Dispatchers.IO) { PaymentGuard.clearSafeWord() }
                hasWord = false; word = ""; result = "Safe word removed."
            }) { Text("Remove") }
        } else {
            Button(enabled = word.trim().length >= 3 && !busy, onClick = {
                busy = true
                val typed = word
                scope.launch(Dispatchers.Default) {
                    val saved = PaymentGuard.setSafeWord(typed)
                    withContext(Dispatchers.Main) { hasWord = saved; word = ""; result = if (saved) "Safe word saved." else "Use at least 3 letters."; busy = false }
                }
            }) { Text("Save safe word") }
        }
    }
    result?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
}

@Composable
private fun InvoiceCheck(p: TrustedPayee, dismiss: () -> Unit, done: (String) -> Unit) {
    var input by remember(p.id) { mutableStateOf("") }
    var source by remember { mutableStateOf("Invoice") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    AlertDialog(onDismissRequest = { if (!busy) dismiss() }, title = { Text(raw("Check ${p.name}")) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Paste a payment request to check for pressure, secrecy or a request to avoid calls. For account comparison, enter one account or IBAN. Routing numbers are not compared.")
                OutlinedTextField(input, { input = it }, label = { Text("Message, invoice or account") }, maxLines = 5, enabled = !busy)
                if (input.length > 6000) Text("Shorten the request to 6,000 characters or fewer.")
                Text("Where did the request arrive?")
                FlowRow { PaymentReview.channels.forEach { value ->
                    androidx.compose.material3.FilterChip(selected = value == source, onClick = { source = value }, label = { Text(value) }, enabled = !busy)
                } }
                Text("ShieldLark discards pasted text. It keeps masked details, fingerprints, warnings and channel history on this phone.")
            }
        }, confirmButton = {
            Button(enabled = !busy && input.isNotBlank() && input.length <= 6000, onClick = {
                busy = true
                scope.launch {
                    val result = withContext(Dispatchers.IO) { PaymentGuard.checkAccount(p.id, input, source) }
                    input = ""
                    done(result.explanation)
                }
            }) { Text("Compare") }
        }, dismissButton = { TextButton(enabled = !busy, onClick = dismiss) { Text("Cancel") } })
}

@Composable
private fun CallbackHistory(c: VerificationCase) {
    for (r in c.callbacks.asReversed()) {
        val end = if (r.phoneEnd.isBlank()) "" else " ending ${r.phoneEnd}"
        Text("${whenText(r.at)} · ${r.result}", fontWeight = FontWeight.SemiBold)
        Text("${r.method}$end" + if (r.remembered) " · Details saved" else "")
        if (r.endings.isNotEmpty()) Text("Destination endings · " + r.endings.joinToString())
    }
}

@Composable
private fun CallbackDialog(c: VerificationCase, p: TrustedPayee?, now: Long, dismiss: () -> Unit,
                           save: (String?, String, Boolean) -> Unit) {
    val phones = p?.callbackPhones(now).orEmpty()
    var selected by remember(c.id) { mutableStateOf<String?>(null) }
    var answer by remember(c.id) { mutableStateOf("") }
    var keep by remember(c.id) { mutableStateOf(false) }
    val canSave = p != null && c.destinations.size <= 1 &&
        (c.destinations.any { it.fp.isNotBlank() } || (c.numberChange && c.senderIsPhone && !c.senderKnown))
    AlertDialog(onDismissRequest = dismiss, title = { Text("Record callback") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(raw(c.title), fontWeight = FontWeight.Bold)
            c.destinations.forEach { Text(it.describe()) }
            Text("Choose the number you called. Never use a number supplied with the request. This record reflects your answer only.")
            (phones + "").forEach { n ->
                androidx.compose.material3.FilterChip(selected == n, { selected = n }, {
                    Text(if (n.isEmpty()) "Other independently known number" else pretty(n))
                })
            }
            Text("What did they say?")
            FlowRow {
                listOf("Confirmed", "Denied", "No answer").forEach { status ->
                    androidx.compose.material3.FilterChip(answer == status, { answer = status }, { Text(status) })
                }
            }
            if (answer == "Denied") Text("This will close the check as a scam.")
            if (answer == "No answer") Text("The check stays open. Wait before paying.")
            if (answer == "Confirmed" && canSave) Row(Modifier.toggleRow(keep, role = Role.Checkbox) { keep = it }, verticalAlignment = Alignment.CenterVertically) {
                Checkbox(keep, null)
                Text("Add the confirmed details to this payee")
            }
        }
    }, confirmButton = {
        Button(enabled = answer.isNotEmpty() && (selected == "" || phones.any { it == selected }),
            onClick = { save(selected?.ifEmpty { null }, answer, canSave && keep && answer == "Confirmed") }) { Text("Save receipt") }
    }, dismissButton = { TextButton(onClick = dismiss) { Text("Cancel") } })
}
