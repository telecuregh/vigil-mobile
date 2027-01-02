package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import android.graphics.Bitmap
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import app.vigil.security.behavioral.TrustManager
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.TrustedUserBlocked
import app.vigil.security.vault.VaultStore
import app.vigil.security.vault.VaultSyncManager
import app.vigil.security.vault.VaultSyncManager.Join
import app.vigil.security.vault.VaultSyncManager.JoinFailure
import app.vigil.security.vault.VaultSyncNote
import app.vigil.security.vault.VaultSyncOutcome
import app.vigil.security.vault.VaultSyncPairing
import app.vigil.security.vault.VaultSyncProtocol
import app.vigil.security.vault.VaultJoinRules
import app.vigil.security.vault.VaultSyncState
import app.vigil.security.vault.VaultSyncStopped
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

private const val DAY_MS = 86_400_000L
/** How long before the server would delete an unused copy the screen starts to say so. */
private const val IDLE_WARNING_DAYS = 60

private fun at(ms: Long): String = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(ms))
private fun count(n: Int, one: String, many: String) = if (n == 1) "1 $one" else "$n $many"

private fun outcomeText(o: VaultSyncOutcome): String = when (o) {
    VaultSyncOutcome.OK -> "Everything is in sync."
    VaultSyncOutcome.NOT_READY -> "The vault is locked. Unlock it and try again."
    VaultSyncOutcome.OFFLINE -> "ShieldLark's server can't be reached. Your changes are safe on this phone and will sync when you are online."
    VaultSyncOutcome.SERVER_ERROR -> "ShieldLark's server had a problem. Nothing was lost. Try again in a few minutes."
    VaultSyncOutcome.TOO_MANY_REQUESTS -> "This phone has asked the server too often. Wait an hour and try again."
    VaultSyncOutcome.PLAN_REQUIRED -> "Sync needs the ShieldLark Privacy plan or higher. Your items stay on this phone."
    VaultSyncOutcome.NOT_SIGNED_IN -> "ShieldLark's server doesn't recognize this phone. Activate your license again in More, License."
    VaultSyncOutcome.WRONG_SERVER -> "This phone now uses a different ShieldLark server than the one your vault syncs through. Sync is paused."
    VaultSyncOutcome.BUSY -> "Your other phone was saving at the same time. ShieldLark will try again."
    VaultSyncOutcome.GONE -> "The copy on the server no longer exists."
    VaultSyncOutcome.CODE_CHANGED -> "The sync code was changed on another phone."
    VaultSyncOutcome.NEEDS_UPDATE -> "Your other phone has a newer ShieldLark. Update ShieldLark on this phone to go on syncing."
    VaultSyncOutcome.TOO_LARGE -> "Your vault is too large to sync. Your items stay on this phone. Long notes take the most room, and so do the older values listed in an item under \"Also saved on another phone\". Remove the ones you don't need."
    VaultSyncOutcome.QUOTA -> "The space for synced vaults is used up. Your items stay on this phone."
    VaultSyncOutcome.LOCAL_ERROR -> "This phone could not save the vault. Free up some storage and try again."
    VaultSyncOutcome.OLD_COPY -> "The server gave this phone an older copy of your vault than your other phone has, so ShieldLark did not use it. On your other phone, open Sync between my devices and tap Sync now. Then try again here."
    VaultSyncOutcome.FILES_WAITING -> "Some attached files are still only on the server, so nothing was changed."
}

private fun noteText(name: String): String? = when (VaultSyncNote.entries.firstOrNull { it.name == name }) {
    VaultSyncNote.SERVER_WAS_OLDER -> "The server's copy was older than what this phone had already seen, so this phone sent its own copy."
    VaultSyncNote.SERVER_COPY_DAMAGED -> "The server's copy was damaged or not written by your phones. It was not used, and this phone replaced it."
    VaultSyncNote.SERVER_COPY_DIFFERED -> "The server held two versions of your vault. ShieldLark merged them. Check your most recent changes."
    VaultSyncNote.CLOCK_AHEAD_ITEMS -> "Some items have a date in the future. Check the date and time on all your phones."
    VaultSyncNote.KEPT_BOTH -> "Two of your phones changed the same item. ShieldLark kept both versions. Open the items marked with a copy symbol in the vault to choose."
    VaultSyncNote.DELETED_ITEM_RETURNED -> "An item you deleted was changed on another phone before that phone knew. ShieldLark kept it. Delete it again if you no longer need it."
    VaultSyncNote.NONE, null -> null
}

private fun codeErrorText(e: VaultSyncPairing.CodeError?): String = when (e) {
    VaultSyncPairing.CodeError.EMPTY -> "Enter the code shown on the new phone."
    VaultSyncPairing.CodeError.NOT_A_SYNC_CODE -> "That is not a ShieldLark sync code."
    VaultSyncPairing.CodeError.NEWER_VERSION -> "That code is from a newer ShieldLark. Update ShieldLark on this phone first."
    VaultSyncPairing.CodeError.OLDER_VERSION -> "The new phone has an older ShieldLark. Update ShieldLark there, then start again."
    VaultSyncPairing.CodeError.WRONG_LENGTH -> "The code has 14 groups of 4 characters. Check that none is missing."
    VaultSyncPairing.CodeError.BAD_CHARACTER -> "The code has a character that is never used in sync codes. Check it again."
    VaultSyncPairing.CodeError.TYPO, null -> "There is a typo in the code. Check it again."
}

private fun qr(text: String, size: Int = 640): Bitmap? = try {
    val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size, mapOf(EncodeHintType.MARGIN to 2))
    val pixels = IntArray(size * size) { if (m.get(it % size, it / size)) android.graphics.Color.BLACK else android.graphics.Color.WHITE }
    Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888)
} catch (_: Exception) { null }

/**
 * Sync between the person's own phones: turn it on, add a phone, see what happened last, and leave. Like the rest of
 * the app this window blocks screenshots and screen recording (OverlayGuard.harden in MainActivity).
 */
@Composable
fun VaultSyncScreen(onBack: () -> Unit) {
    val restricted by TrustManager.restrictions.collectAsState()
    if (restricted?.canAccessVault == false) { TrustedUserBlocked("the vault", restricted!!.name); return }

    val scope = rememberCoroutineScope()
    val unlocked by VaultStore.unlocked.collectAsState()
    val state by VaultStore.syncState.collectAsState()
    val stopped by VaultStore.syncStopped.collectAsState()
    val items by VaultStore.items.collectAsState()
    val running by VaultSyncManager.running.collectAsState()
    val join by VaultSyncManager.join.collectAsState()
    var message by remember { mutableStateOf<String?>(null) }
    var adding by remember { mutableStateOf(false) }
    var confirm by remember { mutableStateOf<Action?>(null) }
    /** The person wants to join another phone's group and is told first what that means. */
    var joining by remember { mutableStateOf(false) }
    /** What the person asked for, and how many files it would destroy. */
    var losing by remember { mutableStateOf<Pair<Action, Int>?>(null) }
    fun act(a: Action, loseUpTo: Int) {
        message = null
        scope.launch {
            message = when (a) {
                Action.STOP -> if (VaultSyncManager.stopHere()) "Sync is off on this phone. Your items are still here." else "The vault locked itself before sync was turned off. Unlock it and try again."
                Action.CHANGE_CODE -> {
                    val o = VaultSyncManager.changeCode(loseUpTo) { n -> losing = a to n }
                    if (o == VaultSyncOutcome.OK) "The sync code was changed. Add your other phones again." else "The sync code was not confirmed as changed. " + outcomeText(o)
                }
                Action.DELETE -> { val r = VaultSyncManager.deleteServerCopy(loseUpTo); if (r.filesLeft > 0) losing = a to r.filesLeft; when (r.result) {
                    VaultSyncProtocol.Deleted.VERIFIED -> "The copy on the server was deleted. ShieldLark checked, and it is gone."
                    VaultSyncProtocol.Deleted.NOT_CONFIRMED -> "The server said it deleted the copy, but ShieldLark could not check. Sync is off on this phone."
                    VaultSyncProtocol.Deleted.FAILED -> "The copy was not deleted. " + outcomeText(r.outcome)
                } }
            }
        }
    }

    val leave = { VaultSyncManager.endJoin(); onBack() }
    BackHandler { when { adding -> adding = false; joining && join is Join.None -> joining = false; join !is Join.None -> VaultSyncManager.endJoin(); else -> leave() } }
    LaunchedEffect(unlocked) { if (!unlocked) { adding = false; joining = false; confirm = null; losing = null } }
    LaunchedEffect(join) { if (join !is Join.None) joining = false }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = { when { adding -> adding = false; joining && join is Join.None -> joining = false; join !is Join.None -> VaultSyncManager.endJoin(); else -> leave() } }) { Icon(Icons.Filled.ArrowBack, "Back") }
            Text("Sync between my devices", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }
        val current = state
        when {
            !unlocked -> SectionCard("The vault is locked") {
                Text("Unlock your vault to see or change sync.", style = MaterialTheme.typography.bodyMedium)
                if (join is Join.Failed) Text("Adding this phone was stopped. Start again after you unlock.", style = MaterialTheme.typography.bodySmall)
                Button(onClick = leave) { Text("Go to the vault") }
            }
            join !is Join.None -> JoinCard(join, again = { VaultSyncManager.endJoin(); joining = true }) { message = null }
            joining && current == null -> BeforeJoinCard(items.count { !it.decoy }, VaultJoinRules.needsPassword(items.size)) { joining = false }
            adding && current != null -> AddPhoneCard { adding = false }
            current != null -> {
                StatusCard(current, items.count { !it.decoy }, running, message) { message = null; scope.launch { message = outcomeText(VaultSyncManager.syncNow()).takeIf { VaultStore.syncState.value != null } } }
                PhonesCard(current, running) { message = null; adding = true }
                AttachmentsCard(current)
                SectionCard("Leave or reset") {
                    Action.entries.forEach { a ->
                        Text(a.explanation, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        OutlinedButton(onClick = { confirm = a }, enabled = !running) { Text(a.button) }
                        if (a != Action.entries.last()) HorizontalDivider()
                    }
                }
            }
            else -> OffCard(stopped, running, message,
                turnOn = { message = null; scope.launch { val o = VaultSyncManager.turnOn(); if (VaultStore.syncState.value == null) message = outcomeText(o) } },
                joinOther = { message = null; joining = true })
        }
        if (unlocked && !adding && !joining && join is Join.None) PrivacyCard(current?.idleDays ?: 0)
    }

    confirm?.let { a ->
        AlertDialog(onDismissRequest = { confirm = null }, title = { Text(a.button) }, text = { Text(a.explanation) },
            dismissButton = { TextButton({ confirm = null }) { Text("Cancel") } },
            confirmButton = {
                TextButton({
                    confirm = null
                    act(a, 0)
                }) { Text(if (a == Action.DELETE) "Delete" else if (a == Action.STOP) "Stop syncing" else "Change it") }
            })
    }

    losing?.let { (a, n) ->
        AlertDialog(onDismissRequest = { losing = null }, title = { Text("Files would be lost") }, text = { Text(filesLost(n)) },
            dismissButton = { TextButton({ losing = null }) { Text("Keep the files") } },
            confirmButton = { TextButton({ losing = null; act(a, n) }) { Text("Go on and lose them", color = MaterialTheme.colorScheme.error) } })
    }
}

private const val STOP_WARNING = "If a website, a message, an email or a person on a call told you to do this, stop. It is a trick to steal your vault."
private fun filesLost(n: Int) = "${count(n, "attached file", "attached files")} could not be copied from the server to this phone. If no other phone of yours has them, they are gone for good after this. You can try again later on a better connection."

private enum class Action(val button: String, val explanation: String) {
    STOP("Stop syncing on this phone", "Your items stay on this phone. Your other phones go on syncing. This phone no longer gets their changes."),
    CHANGE_CODE("Change the sync code", "Use this if you lost a phone or no longer trust one. Your other phones stop syncing until you add them again. A phone that already has your items keeps them, so also change the passwords that matter most."),
    DELETE("Delete the copy on the server", "Removes your encrypted vault from ShieldLark's server now. Sync stops on all your phones. Every phone keeps the items it has."),
}

@Composable
private fun OffCard(stopped: VaultSyncStopped, running: Boolean, message: String?, turnOn: () -> Unit, joinOther: () -> Unit) {
    val why = when (stopped) {
        VaultSyncStopped.NONE -> null
        VaultSyncStopped.SERVER_COPY_GONE -> "Sync stopped because the copy on the server is gone. It was deleted from another phone, or was not used for a long time. Your items are still here."
        VaultSyncStopped.CODE_CHANGED -> "Sync stopped because the sync code was changed on another phone. Your items are still here. To sync again, join from the phone where you changed it."
        VaultSyncStopped.KEYS_UNREADABLE -> "Sync stopped because this phone's secure storage was reset. Your items are still here. Join again from another phone."
    }
    SectionCard("Sync is off") {
        if (why != null) Text(why, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.tertiary)
        Text("Keep the same vault on all your phones. A change on one shows up on the others.", style = MaterialTheme.typography.bodyMedium)
        if (message != null) Text(message, style = MaterialTheme.typography.bodyMedium)
        Text("First phone", style = MaterialTheme.typography.titleSmall)
        Button(onClick = turnOn, enabled = !running) { Text(if (running) "Working…" else "Turn on sync") }
        Text("Already syncing on another phone", style = MaterialTheme.typography.titleSmall)
        OutlinedButton(onClick = joinOther, enabled = !running) { Text("Join from another phone") }
    }
}

@Composable
private fun StatusCard(s: VaultSyncState, itemCount: Int, running: Boolean, message: String?, syncNow: () -> Unit) = SectionCard("Sync is on") {
    val error = VaultSyncOutcome.entries.firstOrNull { it.name == s.lastOutcome && it != VaultSyncOutcome.OK }
    Text(if (s.lastSyncAt > 0) "Last synced ${at(s.lastSyncAt)}" else "Not synced yet", style = MaterialTheme.typography.titleMedium)
    Text(count(itemCount, "item", "items") + " in this vault", style = MaterialTheme.typography.bodyMedium)
    if (s.lastSyncAt > 0 && s.lastAdded + s.lastUpdated + s.lastRemoved > 0)
        Text("The last sync changed this phone: ${s.lastAdded} added, ${s.lastUpdated} updated, ${s.lastRemoved} removed.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    if (message != null) Text(message, style = MaterialTheme.typography.bodyMedium)
    else if (error != null) Text("Last try, ${at(s.lastTryAt)}: ${outcomeText(error)}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
    noteText(s.lastNote)?.takeIf { System.currentTimeMillis() - s.lastNoteAt < 7 * DAY_MS }?.let { Text("${at(s.lastNoteAt)}: $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary) }
    val minutes = s.clockAheadMs / 60_000
    if (minutes >= 5 || minutes <= -5) Text("This phone's clock is about ${count(Math.abs(minutes).coerceAtMost(9_999_999).toInt(), "minute", "minutes")} ${if (minutes > 0) "ahead" else "behind"}. Turn on automatic date and time, or the wrong version can be the one in use when two phones change the same item.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary)
    if (s.idleDays > 0 && s.lastSyncAt > 0) {
        val left = s.idleDays - (System.currentTimeMillis() - s.lastSyncAt) / DAY_MS
        if (left <= IDLE_WARNING_DAYS) Text("This phone has not synced for a long time. If none of your phones syncs by ${DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(s.lastSyncAt + s.idleDays * DAY_MS))}, the server deletes its copy.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
    }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Button(onClick = syncNow, enabled = !running) { Text(if (running) "Syncing…" else "Sync now") }
        if (running) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
    }
}

@Composable
private fun PhonesCard(s: VaultSyncState, running: Boolean, add: () -> Unit) = SectionCard("Your phones") {
    s.devices.filter { !it.left }.sortedByDescending { it.seen }.forEach { d ->
        Column {
            Text(if (d.id == s.deviceId) "${d.name} (this phone)" else d.name, style = MaterialTheme.typography.bodyLarge)
            Text("Seen ${DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(d.seen))}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    if (s.devices.none { !it.left }) Text("Your phones are listed here after the first sync.", style = MaterialTheme.typography.bodyMedium)
    Text("Don't recognize a phone? Use \"Change the sync code\" below.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    Button(onClick = add, enabled = !running) { Text("Add another phone") }
}

@Composable
private fun AttachmentsCard(s: VaultSyncState) {
    if (s.attachmentsSynced + s.attachmentsWaiting + s.attachmentsSkipped.size == 0) return
    SectionCard("Attached files") {
        Text("${count(s.attachmentsSynced, "file", "files")} synced" + (if (s.attachmentsWaiting > 0) ", ${s.attachmentsWaiting} still to come" else ""), style = MaterialTheme.typography.bodyMedium)
        if (s.attachmentsSkipped.isNotEmpty()) {
            Text("Not synced (only on this phone):", style = MaterialTheme.typography.titleSmall)
            s.attachmentsSkipped.forEach { f ->
                val item = VaultStore.items.value.firstOrNull { it.id == f.itemId }?.title.orEmpty()
                Bullet("${VaultStore.attachmentName(f.attachmentId)}${if (item.isNotEmpty()) " in $item" else ""}: " + (if (f.reason == VaultSyncProtocol.REASON_TOO_LARGE) "too large to sync" else "no space left for synced files"))
            }
        }
    }
}

@Composable
private fun PrivacyCard(idleDays: Int) = SectionCard("What ShieldLark's server can see") {
    Bullet("It cannot read your passwords, passkeys, notes, file names or site names. They are encrypted on your phone, and the key is never sent to the server.")
    Bullet("It can see that an encrypted copy exists, its approximate size, how many files are attached, the day it was last used, and the internet address of a phone while it syncs.")
    Bullet("Someone who broke into the server could not read your vault, but could delete or hold back the copy. Your phones keep their own, so also make a backup in Vault Settings now and then.")
    Bullet("It does not record which phone or license uses which copy.")
    Bullet("Sync runs only while your vault is unlocked. Without internet everything still works, and changes wait.")
    if (idleDays > 0) Bullet("A copy that no phone uses for $idleDays days is deleted from the server.")
}

/** On the phone that already syncs: prove it is the owner, take the new phone's code, wait for the new phone to answer, then show the 6 digits. */
@Composable
private fun AddPhoneCard(done: () -> Unit) {
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var passed by remember { mutableStateOf(false) }
    var typing by remember { mutableStateOf(false) }
    var typed by remember { mutableStateOf("") }
    var ready by remember { mutableStateOf<ByteArray?>(null) }
    var offer by remember { mutableStateOf<VaultSyncPairing.Offer?>(null) }
    var receipt by remember { mutableStateOf<VaultSyncProtocol.ReceiptResult?>(null) }
    var trouble by remember { mutableStateOf<VaultSyncOutcome?>(null) }
    var changing by remember { mutableStateOf(false) }
    var changed by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    /** Files the person was told about and will lose by tapping again. */
    var mayLose by remember { mutableIntStateOf(0) }

    fun take(text: String) {
        val p = VaultSyncPairing.parse(text)
        if (p.publicKey == null) error = codeErrorText(p.error) else { error = null; ready = p.publicKey }
    }
    val scanner = rememberLauncherForActivityResult(ScanContract()) { r -> r.contents?.let { take(it) } }

    SectionCard("Add another phone") {
        val sent = offer
        val key = ready
        // The keys are on their way from the moment "Yes, add my phone" was tapped. The digits come only once the new phone
        // has proved that it holds this phone's ticket and no other (see VaultSyncPairing).
        LaunchedEffect(sent) { if (sent != null) receipt = VaultSyncManager.waitForReceipt(sent) { trouble = it } }
        when {
            sent != null -> {
                val answer = receipt
                when {
                    changed != null -> Text(changed!!, style = MaterialTheme.typography.bodyMedium)
                    answer == null -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                        Text(if (trouble == null) "Waiting for your new phone to answer. The digits to type there appear here." else "Can't reach ShieldLark's server. Still trying…", style = MaterialTheme.typography.bodyMedium)
                    }
                    answer.receipt == VaultSyncProtocol.Receipt.CONFIRMED -> {
                        Text("Type these digits on the new phone:", style = MaterialTheme.typography.bodyMedium)
                        Text(VaultSyncPairing.spaced(sent.confirmCode), style = MaterialTheme.typography.displaySmall, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                    }
                    answer.receipt == VaultSyncProtocol.Receipt.NOT_OURS -> Text("Stop. The new phone received something this phone did not send, so someone may be interfering. Cancel on the new phone and don't type any digits there. Then change the sync code below and try again on another network.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                    answer.receipt == VaultSyncProtocol.Receipt.WAITING -> Text("The new phone did not answer in time. Start again on both phones.", style = MaterialTheme.typography.bodyMedium)
                    else -> Text(outcomeText(answer.outcome) + " Start again on both phones.", style = MaterialTheme.typography.bodyMedium)
                }
                if (changed == null) {
                    Text("The key to your vault was sent to the phone whose code you scanned. If that was not your phone, change the sync code now. Stopping here is not enough.", style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(enabled = !changing, onClick = {
                        changing = true
                        scope.launch {
                            val o = VaultSyncManager.changeCode(mayLose) { n -> mayLose = n; error = filesLost(n) + " " + "Tap the button again to change the code anyway." }
                            if (o == VaultSyncOutcome.OK) changed = "The sync code was changed. The phone you just added, and your other phones, can no longer sync. Add your own phones again. If a stranger's phone was added, also change the passwords that matter most."
                            else if (o != VaultSyncOutcome.FILES_WAITING) error = "The sync code was not confirmed as changed. " + outcomeText(o)
                            changing = false
                        }
                    }) { Text(if (changing) "Changing…" else "That was not my phone") }
                }
                Button(onClick = done, enabled = !changing) { Text(if (receipt == null && changed == null) "Close" else "Done") }
            }
            !passed -> {
                Text("The phone you add will be able to read everything in your vault. Enter your master password to go on.", style = MaterialTheme.typography.bodyMedium)
                OutlinedTextField(password, { password = it }, label = { Text("Master password") }, singleLine = true, visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password), modifier = Modifier.fillMaxWidth())
                Button(enabled = password.isNotEmpty() && !busy, onClick = {
                    busy = true; error = null
                    val pw = password.toCharArray(); password = ""
                    scope.launch {
                        passed = withContext(Dispatchers.Default) { try { VaultStore.verifyPassword(pw) } finally { pw.fill('\u0000') } }
                        if (!passed) error = "That is not your master password."
                        busy = false
                    }
                }) { Text(if (busy) "Checking…" else "Continue") }
            }
            key != null -> {
                Text("Is this your own phone, in your hand, showing \"Join from another phone\" in ShieldLark?", style = MaterialTheme.typography.titleSmall)
                Text("If the code came from a website, a message, an email or a person on a call, stop. It is a trick to steal your vault.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                Button(enabled = !busy, onClick = {
                    busy = true; error = null
                    scope.launch {
                        val r = VaultSyncManager.offer(key)
                        when {
                            r.outcome == VaultSyncOutcome.OK -> offer = r.offer
                            r.problem == VaultSyncProtocol.OfferProblem.CODE_ALREADY_USED -> { ready = null; error = "This code was already used. Go back on the new phone, start again, and scan the new code. If you did not use it, someone else may have seen it." }
                            r.problem == VaultSyncProtocol.OfferProblem.UNUSABLE_CODE -> { ready = null; error = "That code can't be used. Start again on the new phone." }
                            else -> error = outcomeText(r.outcome)
                        }
                        busy = false
                    }
                }) { Text(if (busy) "Sending…" else "Yes, add my phone") }
                OutlinedButton(onClick = done, enabled = !busy) { Text("No, stop") }
            }
            else -> {
                Bullet("On the new phone, open ShieldLark, then Vault, Vault Settings, Sync between my devices.")
                Bullet("Tap \"Join from another phone\". It shows a code.")
                Bullet("Scan that code with this phone.")
                Button(onClick = {
                    try { scanner.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("Scan the code on your new phone").setBeepEnabled(false).setOrientationLocked(false)) }
                    catch (e: Exception) { error = "The camera can't be opened. Type the code instead."; typing = true }
                }) { Text("Scan the code") }
                if (!typing) TextButton(onClick = { typing = true }) { Text("Type the code instead") }
                else {
                    OutlinedTextField(typed, { typed = it.take(120) }, label = { Text("Code from the new phone") }, supportingText = { Text("14 groups of 4 characters. Dashes and spaces don't matter.") },
                        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii), textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace), modifier = Modifier.fillMaxWidth())
                    Button(onClick = { take(typed) }) { Text("Continue") }
                }
            }
        }
        error?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error) }
        if (sent == null) TextButton(onClick = done, enabled = !busy) { Text("Cancel") }
    }
}

/** On the phone that wants to join: what the other side gets, the warning against a caller's trick, and the master password. */
@Composable
private fun BeforeJoinCard(items: Int, needsPassword: Boolean, cancel: () -> Unit) = SectionCard("Join from another phone") {
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    Text("Is the other phone your own, in your hand?", style = MaterialTheme.typography.titleSmall)
    Text(STOP_WARNING, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
    if (needsPassword) {
        Text("${count(items, "item", "items")} in this vault will be sent to the other phone, passwords included. So will every later change, until you stop syncing.", style = MaterialTheme.typography.bodyMedium)
        Text("Enter this vault's master password to go on.", style = MaterialTheme.typography.bodyMedium)
        OutlinedTextField(password, { password = it; error = null }, label = { Text("Master password") }, singleLine = true, visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password), modifier = Modifier.fillMaxWidth())
    }
    error?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error) }
    Button(enabled = !busy && (!needsPassword || password.isNotEmpty()), onClick = {
        busy = true; error = null
        val pw = if (needsPassword) password.toCharArray() else null
        password = ""
        scope.launch {
            if (!VaultSyncManager.startJoin(pw)) error = "That is not your master password."
            busy = false
        }
    }) { Text(if (busy) "Checking…" else "Yes, it is my phone") }
    OutlinedButton(onClick = cancel, enabled = !busy) { Text("No, stop") }
}

/** On the new phone: show the code, then take the 6 digits. */
@Composable
private fun JoinCard(step: Join, again: () -> Unit, clear: () -> Unit) = SectionCard("Join from another phone") {
    when (step) {
        is Join.ShowCode -> {
            Text("On the phone that already syncs, open Sync between my devices, tap \"Add another phone\" and scan this:", style = MaterialTheme.typography.bodyMedium)
            val image = remember(step.qrText) { qr(step.qrText) }
            if (image != null) Image(image.asImageBitmap(), tr("Code for adding this phone"), Modifier.size(260.dp).align(Alignment.CenterHorizontally))
            Text("Show or read this code to nobody else.", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            Text(STOP_WARNING, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            Text("No camera? Type this code there:", style = MaterialTheme.typography.bodySmall)
            Text(step.typed.split("-").chunked(4).joinToString("\n") { it.joinToString("  ") }, style = MaterialTheme.typography.titleMedium, fontFamily = FontFamily.Monospace)
            Text("The code works once, for about 10 minutes. A photo of it can't open your vault.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("If your other phone says the code was already used, cancel here and start again.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                Text(if (step.problem == null) "Waiting for your other phone…" else "Can't reach ShieldLark's server. Still trying…", style = MaterialTheme.typography.bodyMedium)
            }
            OutlinedButton(onClick = { clear(); VaultSyncManager.endJoin() }) { Text("Cancel") }
        }
        is Join.Answering -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
            Text(if (step.problem == null) "Answering your other phone…" else "Can't reach ShieldLark's server. Still trying…", style = MaterialTheme.typography.bodyMedium)
        }
        is Join.EnterDigits -> {
            var digits by remember { mutableStateOf("") }
            Text(STOP_WARNING, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
            Text("Your other phone shows 6 digits in a few seconds. Type them here. If it shows none, tells you to stop, or says the code was already used, cancel.", style = MaterialTheme.typography.bodyMedium)
            OutlinedTextField(digits, { digits = it.filter { c -> c.isDigit() }.take(6) }, label = { Text("6 digits") }, singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
            if (step.wrongTries > 0) Text("Those digits don't match. ${count(3 - step.wrongTries, "try", "tries")} left.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
            Text("Items already on this phone are kept and will also appear on your other phones.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Button(onClick = { val d = digits; digits = ""; VaultSyncManager.enterDigits(d) }, enabled = digits.length == 6) { Text("Join") }
            OutlinedButton(onClick = { clear(); VaultSyncManager.endJoin() }) { Text("Cancel") }
        }
        Join.Working -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp); Text("Getting your vault…", style = MaterialTheme.typography.bodyMedium)
        }
        is Join.Failed -> {
            Text(when (step.reason) {
                JoinFailure.TIMED_OUT -> "The code expired. Start again to get a new one."
                JoinFailure.ALREADY_USED -> "This code was already used. Start again to get a new one."
                JoinFailure.NOT_FOR_THIS_PHONE -> "What arrived was not meant for this phone, so it was not used. Start again."
                JoinFailure.WRONG_DIGITS -> "The digits did not match three times, so nothing was joined. Start again. If the digits were right, someone may be interfering: try another network."
                JoinFailure.VAULT_LOCKED -> "The vault locked itself. Unlock it and start again."
                JoinFailure.NEEDS_PASSWORD -> "This vault is no longer empty, so joining needs its master password. Start again."
                JoinFailure.SERVER -> outcomeText(step.outcome)
            }, style = MaterialTheme.typography.bodyMedium)
            Button(onClick = { clear(); again() }) { Text("Start again") }
            OutlinedButton(onClick = { clear(); VaultSyncManager.endJoin() }) { Text("Close") }
        }
        Join.Done -> {
            Text("This phone now syncs with your others.", style = MaterialTheme.typography.bodyMedium)
            Button(onClick = { clear(); VaultSyncManager.endJoin() }) { Text("Done") }
        }
        Join.None -> {}
    }
}
