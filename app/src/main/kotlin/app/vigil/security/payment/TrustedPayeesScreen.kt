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

        Text("The people you really pay, with the phone numbers you already had for them. When a message says a number changed or asks you to pay somewhere new, Vigil reminds you to call the saved number first.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (PaymentGuard.storageError) Text("Vigil could not open its saved payees on this phone. Changes you make now may not be kept.",
            color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        note?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall) }

        // ---- Open checks ----
        val open = cases.filter { it.open }
        if (open.isEmpty()) {
            SectionCard("Check before you pay") {
                Text("Nothing is waiting. If a message asks you to pay somewhere new, or someone says their number changed, it will show up here with a button to call the number you saved.",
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
                Text("No one yet. Add the people and businesses you send money to: family, your landlord, anyone who could be imitated. Use a number you have already called them on.",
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

        // ---- How it works ----
        SectionCard("How it works") {
            Bullet("You save the people you pay and a number you already trust for each of them.")
            Bullet("Vigil reads incoming messages on this phone. If one says a number or account changed, or asks you to pay somewhere that isn't saved for that person, it opens a check here.")
            Bullet("You call the saved number, never one from the message, and tell Vigil what they said. Vigil never moves or blocks money.")
        }

        // ---- Settings ----
        SectionCard("Settings") { PayeeSettings(scope) }

        // ---- History ----
        val closed = cases.filter { !it.open }.take(10)
        if (closed.isNotEmpty()) SectionCard("Recent checks") {
            closed.forEach { c ->
                val outcome = when (c.status) {
                    CaseStatus.VERIFIED.name -> "Confirmed by a call"
                    CaseStatus.SCAM.name -> "Marked as a scam"
                    else -> "Closed after a week with no answer"
                }
                Column(Modifier.padding(vertical = 2.dp)) {
                    Text(c.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                    Text("$outcome · ${whenText(c.closedAt)}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }

    // ---- "They confirmed it" ----
    confirming?.let { c ->
        val p = payees.firstOrNull { it.id == c.payeeId }
        val newAccount = c.destinations.any { it.fp.isNotEmpty() && it.type != DestType.GIFT_CARD.name }
        val newNumber = c.numberChange && c.senderIsPhone && !c.senderKnown
        val canRemember = p != null && (newAccount || newNumber)
        var keepDetails by remember(c.id) { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { confirming = null },
            title = { Text("Did you call the number you saved?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Only confirm if you reached ${p?.name ?: "them"} on a number you already had, and they told you the request is real. A reply to the message, or a call to a number from the message, does not count.")
                    if (canRemember) Row(modifier = Modifier.toggleRow(keepDetails, role = Role.Checkbox) { keepDetails = it }, verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = keepDetails, onCheckedChange = null, modifier = Modifier.padding(14.dp))
                        Text(when {
                            newAccount && newNumber -> "Save the new number and account for ${p?.name}"
                            newNumber -> "Save the new number for ${p?.name}"
                            else -> "Save the new account for ${p?.name}"
                        }, style = MaterialTheme.typography.bodyMedium)
                    }
                    if (p == null) Text("Add them under People you pay so Vigil knows their numbers next time.", style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val keep = keepDetails && canRemember
                    scope.launch(Dispatchers.IO) { PaymentGuard.markVerified(c.id, keep) }
                    confirming = null
                }) { Text("Yes, they confirmed it") }
            },
            dismissButton = { TextButton(onClick = { confirming = null }) { Text("Not yet") } },
        )
    }

    // ---- After "It was a scam" ----
    scamClosed?.let { c ->
        val stranger = c.senderIsPhone && !c.senderKnown
        var blocked by remember(c.id) { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { scamClosed = null },
            title = { Text("Marked as a scam") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Don't send money or codes, and don't reply. If you already paid, call your bank or mobile money provider now and ask them to stop it.")
                    if (stranger) Text("Vigil will treat any new message from this number as High risk.")
                    else Text("The message came from someone you know, so their phone or account may have been taken over. Tell them, on the number you saved.")
                    Text("In the US you can report it at ReportFraud.ftc.gov.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (stranger && blocked) Text("Calls from ${c.sender} are now blocked.", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = { TextButton(onClick = { scamClosed = null }) { Text("Done") } },
            dismissButton = {
                if (stranger && !blocked) TextButton(onClick = { runCatching { NumberIntel.block(c.sender) }; blocked = true }) { Text("Block this number") }
            },
        )
    }

    // ---- Remove a payee ----
    removing?.let { p ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text("Remove ${p.name}?") },
            text = { Text("Vigil will forget their saved numbers and accounts, and will no longer check messages that use their name.") },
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
            Text("From ${if (contactName != null) "$contactName ($from)" else from} · ${c.channel}" + if (c.asks > 1) " · ${c.asks} messages" else "",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        c.reasons.forEach { Bullet(it) }
        if (c.quotes.isNotEmpty()) {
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
            OutlinedButton(onClick = onConfirmed, modifier = Modifier.weight(1f)) { Text("They confirmed it") }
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
        Text("This lets Vigil link a message like \"Hi mom, new number\" or \"this is your landlord\" to the right person.",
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
        Text("Vigil offers these numbers when a message needs checking. Include the country code (+1, +233...) for anyone abroad.",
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
            Text("An older version saved only \"account ending ${d.legacyHint}\". Add the full account number below so Vigil can recognize it.",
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
        Text("Vigil keeps only a scrambled fingerprint and the last 4 characters of each account. The full number is never stored.",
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
        subtitle = if (on) "On. Texts, chat notifications and emails Vigil already screens are checked on this phone." else "Off. Messages are not checked against your payees.",
        checked = on,
        onCheckedChange = { on = it; PaymentGuard.enabled = it },
    )
    HorizontalDivider()
    Text("Family safe word", fontWeight = FontWeight.SemiBold)
    Text(if (hasWord) "A safe word is set. Vigil keeps only a scrambled check of it and cannot show it to anyone. Open checks remind you to ask for it."
        else "Agree on a word only your family knows. If someone asks for money in a hurry, ask them for it. Vigil keeps only a scrambled check of the word, never the word itself.",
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
