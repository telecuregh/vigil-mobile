@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.parental

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.provider.Settings
import android.text.format.DateUtils
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import app.vigil.security.core.A11y
import app.vigil.security.edition.Edition
import app.vigil.security.overlay.VigilAccessibilityService
import app.vigil.security.ui.EventNav
import app.vigil.security.ui.SectionCard
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import app.vigil.security.ui.toggleRow
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

private fun Context.fragmentActivity(): FragmentActivity? {
    var c: Context? = this
    while (c is ContextWrapper) { if (c is FragmentActivity) return c; c = c.baseContext }
    return null
}

private fun qr(text: String, size: Int = 640): Bitmap? = runCatching {
    val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size, mapOf(EncodeHintType.MARGIN to 2))
    val px = IntArray(size * size) { i -> if (m.get(i % size, i / size)) android.graphics.Color.BLACK else android.graphics.Color.WHITE }
    Bitmap.createBitmap(px, size, size, Bitmap.Config.ARGB_8888)
}.getOrNull()

private fun waitText(ms: Long): String { val min = (ms + 59_999) / 60_000; return if (min >= 60) "${min / 60} h ${min % 60} min" else "$min min" }

@Composable private fun Small(text: String, error: Boolean = false) =
    Text(text, style = MaterialTheme.typography.bodySmall, color = if (error) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)

@Composable private fun BigCode(text: String) =
    Text(text, style = MaterialTheme.typography.headlineSmall, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)

@Composable private fun DigitsField(value: String, label: String, max: Int, hidden: Boolean = false, onChange: (String) -> Unit) = OutlinedTextField(
    value = value, onValueChange = { v -> onChange(v.filter { it in '0'..'9' }.take(max)) }, label = { Text(label) }, singleLine = true,
    keyboardOptions = KeyboardOptions(keyboardType = if (hidden) KeyboardType.NumberPassword else KeyboardType.Number),
    visualTransformation = if (hidden) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None, modifier = Modifier.fillMaxWidth())

/** What the child can always read without a PIN: that controls are on, and exactly what a parent is told. */
@Composable
private fun ChildNotice() {
    SectionCard("What is on") {
        val screen by ScreenTimeManager.configFlow.collectAsState()
        val filter = remember { ContentFilter.getConfig().enabled }
        Text(if (screen.enabled) "Screen time limits are on." else "Screen time limits are off.", style = MaterialTheme.typography.bodyMedium)
        Text(if (filter) "The website filter is on." else "The website filter is off.", style = MaterialTheme.typography.bodyMedium)
        if (ParentalWatch.sharing) Small("A parent's phone is told when controls are switched on or off, when ShieldLark's access is taken away, when the Android settings for ShieldLark are opened, and when the PIN is guessed wrong or reset. It is not told which apps, websites or messages you use.")
        else Small("Nothing about these controls is sent to another phone.")
    }
}

private enum class Reset { NONE, CHOOSE, PARENT, CODE }

/** Shown until the PIN is entered. [onGrant] gets proof that a new PIN may be chosen. */
@Composable
fun ParentalLockedPage(onVerified: () -> Unit, onGrant: (ParentalRecovery.Grant) -> Unit) {
    var pin by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var reset by remember { mutableStateOf(Reset.NONE) }
    BackHandler(enabled = reset != Reset.NONE) { reset = Reset.NONE }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Parental Controls", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        if (reset == Reset.NONE) SectionCard("For the parent") {
            Text("Enter your parental PIN to change settings.", style = MaterialTheme.typography.bodyMedium)
            DigitsField(pin, "6-digit PIN", 6, hidden = true) { pin = it }
            if (error.isNotEmpty()) Small(error, error = true)
            Button(enabled = pin.length == 6, modifier = Modifier.fillMaxWidth(), onClick = {
                when (val r = ParentalPin.verify(pin)) {
                    is ParentalPin.PinResult.SUCCESS, is ParentalPin.PinResult.NOT_SETUP -> onVerified()
                    is ParentalPin.PinResult.WRONG -> error = "Wrong PIN. ${r.attemptsRemaining} tries left."
                    is ParentalPin.PinResult.LOCKED_OUT -> error = "Too many tries. Try again in ${(r.secondsRemaining + 59) / 60} min."
                }
                pin = ""
            }) { Text("Open") }
            TextButton({ reset = Reset.CHOOSE }) { Text("Forgot PIN?") }
        } else ForgotPin(reset, { reset = it }, onGrant)
        ChildNotice()
        SectionCard("Is this your own phone?") {
            Small("If you are in danger, call your local emergency number. If someone set this PIN to control or watch you, use a safe phone to contact a local support service. In the US, you can call the National Domestic Violence Hotline at 1-800-799-7233.")
        }
    }
}

@Composable
private fun ForgotPin(step: Reset, go: (Reset) -> Unit, onGrant: (ParentalRecovery.Grant) -> Unit) {
    val act = LocalContext.current.fragmentActivity()
    val scope = rememberCoroutineScope()
    var msg by remember(step) { mutableStateOf("") }
    fun handle(r: ParentalRecovery.Check) { when (r) {
        is ParentalRecovery.Check.Ok -> onGrant(r.grant)
        is ParentalRecovery.Check.Wrong -> msg = "That isn't right. ${r.left} tries left."
        is ParentalRecovery.Check.Locked -> msg = "Too many tries. Try again in ${(r.seconds + 59) / 60} min."
        ParentalRecovery.Check.NotReady -> msg = "This number has expired. Go back and start again."
    } }
    when (step) {
        Reset.PARENT -> SectionCard("Use the parent's phone") {
            val number = remember { ParentalRecovery.newRequest() }
            var answer by remember { mutableStateOf("") }
            Text("On the parent's phone, open ShieldLark, Parental Controls, \"This is the parent's phone\", then \"Help reset a PIN\". Enter this number there:", style = MaterialTheme.typography.bodyMedium)
            BigCode(ParentPairing.spaced(number))
            Small("Then type the 8 digits that phone shows. No internet is needed. The number works for 15 minutes.")
            DigitsField(answer, "8 digits from the parent's phone", 8) { answer = it }
            if (msg.isNotEmpty()) Small(msg, error = true)
            Button(enabled = answer.length == 8, onClick = { val r = ParentalRecovery.checkAnswer(answer); answer = ""; handle(r) }) { Text("Continue") }
            TextButton({ go(Reset.CHOOSE) }) { Text("Back") }
        }
        Reset.CODE -> SectionCard("Use the recovery code") {
            var code by remember { mutableStateOf("") }
            var busy by remember { mutableStateOf(false) }
            Text("Type the 20-character code you wrote down when you set the PIN. It works once.", style = MaterialTheme.typography.bodyMedium)
            OutlinedTextField(code, { code = it.take(40) }, label = { Text("Recovery code") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, autoCorrectEnabled = false))
            if (msg.isNotEmpty()) Small(msg, error = true)
            Button(enabled = !busy && code.isNotBlank(), onClick = { busy = true; scope.launch {
                val r = withContext(Dispatchers.Default) { ParentalRecovery.checkCode(code) }
                busy = false; handle(r)
            } }) { Text(if (busy) "Checking..." else "Continue") }
            TextButton({ go(Reset.CHOOSE) }) { Text("Back") }
        }
        else -> SectionCard("Reset the PIN") {
            val paired = remember { ParentalRecovery.pairedParents }
            val hasCode = remember { ParentalRecovery.hasCode }
            if (paired.isNotEmpty()) Button({ go(Reset.PARENT) }, Modifier.fillMaxWidth()) { Text("Use the parent's phone") }
            if (hasCode) OutlinedButton({ go(Reset.CODE) }, Modifier.fillMaxWidth()) { Text("Use the recovery code") }
            var left by remember { mutableStateOf(ParentalRecovery.slowLeftMs()) }
            LaunchedEffect(Unit) { while (true) { delay(30_000); left = ParentalRecovery.slowLeftMs() } }
            if (ParentalRecovery.slowOffered) {
                val l = left
                Text("This PIN was set before recovery codes existed, so there is no quick way to prove you are the parent.", style = MaterialTheme.typography.bodyMedium)
                if (l == null) {
                    Small("You can start a slow reset with this phone's screen lock. It takes 24 hours with the phone switched on, a notice shows that it started, and entering the PIN cancels it. The old PIN keeps working until then.")
                    OutlinedButton({ if (act != null) ParentalRecovery.confirmScreenLock(act, "Start a slow PIN reset", { ParentalRecovery.startSlow(); left = ParentalRecovery.slowLeftMs() }, { msg = it }) }) { Text("Start 24-hour reset") }
                } else if (l > 0) {
                    Text("Slow reset running: ${waitText(l)} left.", fontWeight = FontWeight.SemiBold)
                    TextButton({ ParentalRecovery.cancelSlow(); left = null }) { Text("Cancel the reset") }
                } else Button({ if (act != null) ParentalRecovery.confirmScreenLock(act, "Choose a new parental PIN", { ParentalRecovery.finishSlow()?.let(onGrant) }, { msg = it }) }) { Text("Choose a new PIN") }
            } else if (paired.isEmpty() || !hasCode) Small("ShieldLark's support can't reset this PIN: nobody but you holds the code.")
            Small("For safety, this phone's own screen lock can't reset the PIN by itself, because a child usually knows it.")
            if (msg.isNotEmpty()) Small(msg, error = true)
            TextButton({ go(Reset.NONE) }) { Text("Back") }
        }
    }
}

/** Shown once. The code is kept (as a slow hash) only after the parent says it is written down. */
@Composable
fun RecoveryCodeDialog(onSaved: () -> Unit) {
    val code = remember { RecoveryCode.generate() }
    val scope = rememberCoroutineScope()
    var written by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    AlertDialog(onDismissRequest = {}, title = { Text("Write down your recovery code") }, text = {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("If you forget the parental PIN, this code lets you choose a new one. It works once and ShieldLark will not show it again.")
            BigCode(code.replaceFirst(Regex("^(.{14})-"), "$1\n"))
            Text("Keep it on paper, away from your child. Don't save a photo of it on this phone.")
            Row(modifier = Modifier.toggleRow(written, role = Role.Checkbox) { written = it }, verticalAlignment = Alignment.CenterVertically) { Checkbox(checked = written, onCheckedChange = null, modifier = Modifier.padding(14.dp)); Text("I wrote it down") }
        }
    }, confirmButton = { Button(enabled = written && !busy, onClick = { busy = true; scope.launch { withContext(Dispatchers.Default) { ParentalRecovery.saveCode(code) }; onSaved() } }) { Text(if (busy) "Saving..." else "Done") } })
}

/** The Safety tab: what keeps the controls on, who is told, how to get back in, and what Android doesn't let Vigil stop. */
@Composable
fun ParentalSafetyTab(onNewCode: () -> Unit, onParentPhone: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(Unit) { while (true) { delay(5_000); tick++ } }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (!ParentalPin.isSetup) SectionCard("Set a PIN first") { Text("Without a parental PIN anyone holding this phone can change these settings, so nothing here can protect them.", style = MaterialTheme.typography.bodyMedium) }

        // Google allows closing settings pages, and telling another phone, only in apps made solely for parents or companies.
        if (!Edition.FULL) SectionCard("What this edition can't stop") {
            Small("Someone holding this phone can switch ShieldLark off in Android's settings. ShieldLark then can't limit anything, and nobody is told. Check this phone yourself now and then.")
            TextButton({ EventNav.request.value = app.vigil.security.edition.EditionRules.ROUTE }) { Text("What is not included") }
        }
        if (Edition.FULL) SectionCard("Keep ShieldLark switched on") {
            val connected by VigilAccessibilityService.connected.collectAsState()
            var on by remember { mutableStateOf(ParentalWatch.keepSettingsLocked) }
            val open = remember(tick) { SettingsGuard.openMsLeft() }
            val controls = remember(tick) { ParentalWatch.controlsOn() }
            Row(modifier = Modifier.toggleRow(on) { on = it; ParentalWatch.keepSettingsLocked = it }, verticalAlignment = Alignment.CenterVertically) {
                Text("Close Android's settings pages about ShieldLark", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                Switch(checked = on, onCheckedChange = null)
            }
            Small("Only the pages that switch ShieldLark off: its accessibility access, VPN, usage access, device admin and app info. All other settings, calls and emergency features keep working.")
            Text(when {
                !on -> "Off"
                !ParentalPin.isSetup || !controls -> "Not active: it works while a PIN is set and controls are on."
                !connected || !SettingsGuard.attached -> "Not active: turn on ShieldLark's accessibility access."
                open > 0 -> "Open for you: ${waitText(open)} left."
                else -> "Active"
            }, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium)
            if (open > 0) OutlinedButton({ SettingsGuard.closeAgain(); tick++ }) { Text("Lock again now") }
            else OutlinedButton({
                SettingsGuard.allowForAWhile(); tick++
                runCatching { ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${ctx.packageName}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            }) { Text("Open ShieldLark's Android settings") }
            Small("Opens them for 5 minutes.")
        }

        if (Edition.FULL) SectionCard("Tell the parent's phone") {
            var on by remember { mutableStateOf(ParentalWatch.sharing) }
            var busy by remember { mutableStateOf(false) }
            var msg by remember { mutableStateOf("") }
            Row(modifier = Modifier.toggleRow(on, enabled = !busy) { want ->
                    if (!want) { ParentalWatch.stopSharing(); on = false; msg = "Off. The parent's phone is told that updates stopped." }
                    else { busy = true; msg = ""; scope.launch {
                        ParentalWatch.startSharing().onSuccess { n -> on = true; msg = if (n == 1) "On. One parent's phone will be told." else "On. $n parents' phones will be told." }.onFailure { msg = it.message ?: "That didn't work. Try again." }
                        busy = false
                    } }
                }, verticalAlignment = Alignment.CenterVertically) {
                Text("Tell the parents in my ShieldLark family", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                Switch(checked = on, onCheckedChange = null, enabled = !busy)
            }
            Small("Sends only: controls switched on or off, ShieldLark's access taken away, attempts to open ShieldLark's Android settings, a clock changed by hand, and wrong or reset PINs. Never apps, websites, messages or location. This phone shows a \"Parental controls are on\" notice the whole time; if that notice is hidden, updates stop and the parent is told so.")
            if (on) key(tick) {
                val err = ParentalWatch.lastError; val waiting = ParentalWatch.waiting
                if (ParentalWatch.paused) Small("Paused: the notice is hidden. Allow ShieldLark's notifications to continue.", error = true)
                if (err != null) Small("Last try failed: $err" + if (waiting > 0) " $waiting waiting to be sent." else "", error = true)
                if (ParentalWatch.lastSentAt > 0) Small("Last reached ShieldLark's server ${DateUtils.getRelativeTimeSpanString(ParentalWatch.lastSentAt)}.")
            }
            if (msg.isNotEmpty()) Text(msg, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
        }

        if (ParentalClock.changed()) key(tick) { SectionCard("The clock was changed") {
            Text("Someone changed this phone's time or time zone by hand. Bedtime and daily limits still go by the time from before, until the internet's time agrees.", style = MaterialTheme.typography.bodyMedium)
            Small("If the time and time zone on this phone are right now, for example after a trip, use them. If the clock is wrong, correct it in Android's settings first.")
            OutlinedButton({ ParentalClock.accept(ctx); ScreenTimeManager.approvalsChanged(); tick++ }) { Text("Use this phone's time now") }
        } }

        PairParentCard()

        if (ParentalPin.isSetup) SectionCard("Recovery code") {
            Text(if (ParentalRecovery.hasCode) "You have a recovery code. Making a new one cancels the old one." else "You have no recovery code yet.", style = MaterialTheme.typography.bodyMedium)
            OutlinedButton(onNewCode) { Text("Make a new code") }
        }

        SectionCard("What Android still lets a child do") {
            for (t in listOfNotNull(
                "Start the phone in safe mode, where apps like ShieldLark don't run, and switch ShieldLark off or remove it there.",
                "Reset the phone, which removes ShieldLark and all its settings.",
                "Get around the website filter with another VPN, a browser that hides its lookups, or another device.",
                if (Edition.FULL) "Stop ShieldLark before it can report. If a phone that shares with you is silent for a day, your phone is told." else "Switch off ShieldLark's accessibility access, or remove ShieldLark, in Android's settings.",
            )) Small("- $t")
            Text("For a younger child, use Google Family Link as well. It is free, built into Android, and holds deeper control than any app can: under 13, a child can't stop supervision, and a teen under 18 needs a parent's approval.", style = MaterialTheme.typography.bodyMedium)
            OutlinedButton({ runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://families.google/familylink/")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } }) { Text("About Google Family Link") }
        }
        TextButton(onParentPhone) { Text("This is the parent's phone") }
    }
}

/** On the child's phone: shows a QR code for the parent's phone, then checks the number that phone gives back. */
@Composable
private fun PairParentCard() {
    var phones by remember { mutableStateOf(ParentalRecovery.pairedParents) }
    var secret by remember { mutableStateOf<ByteArray?>(null) }
    var name by remember { mutableStateOf("") }
    var number by remember { mutableStateOf("") }
    var msg by remember { mutableStateOf("") }
    if (!ParentalPin.isSetup) return
    SectionCard("Parent's phone for PIN resets") {
        Small("If you forget the PIN, a paired phone lets you choose a new one. It works without internet, and ShieldLark's server is not involved.")
        phones.forEach { p -> Row(verticalAlignment = Alignment.CenterVertically) {
            Text(raw(p.name), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
            TextButton({ ParentalRecovery.unpair(p.id); phones = ParentalRecovery.pairedParents }) { Text("Remove") }
        } }
        val s = secret
        if (s == null) { if (ParentalRecovery.canPairMore()) OutlinedButton({ secret = ParentPairing.newSecret(); msg = "" }) { Text(if (phones.isEmpty()) "Pair a parent's phone" else "Pair another phone") } }
        else {
            Text("1. On the parent's phone open ShieldLark, Parental Controls, \"This is the parent's phone\", then scan this:", style = MaterialTheme.typography.bodyMedium)
            remember(s) { qr(ParentPairing.qrFor(s)) }?.let { Image(it.asImageBitmap(), tr("Pairing QR code"), Modifier.size(220.dp).align(Alignment.CenterHorizontally)) }
            Small("Can't scan? Type this code there: ${ParentPairing.codeFor(s)}")
            Text("2. Type the 8 digits the parent's phone shows:", style = MaterialTheme.typography.bodyMedium)
            DigitsField(number, "8 digits", 8) { number = it }
            OutlinedTextField(name, { name = it.take(40) }, label = { Text("Name for that phone, like Mom") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Button(enabled = number.length == 8, onClick = {
                    if (ParentalRecovery.finishPairing(s, name, number)) { phones = ParentalRecovery.pairedParents; secret = null; name = ""; msg = "Paired." }
                    else msg = "Those digits don't match. Check the parent's phone."
                    number = ""
                }) { Text("Finish") }
                TextButton({ secret = null; number = ""; msg = "" }) { Text("Cancel") }
            }
        }
        if (msg.isNotEmpty()) Text(msg, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
    }
}

/** The parent's side: pair with a child's phone, help reset its PIN, and see when each child's phone last checked in. */
@Composable
fun ParentPhonePage(onBack: () -> Unit) {
    val act = LocalContext.current.fragmentActivity()
    var children by remember { mutableStateOf(ParentalRecovery.children) }
    var secret by remember { mutableStateOf<ByteArray?>(null) }
    var typed by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var pairNumber by remember { mutableStateOf<String?>(null) }
    var helping by remember { mutableStateOf<PairedPhone?>(null) }
    var request by remember { mutableStateOf("") }
    var answer by remember { mutableStateOf<String?>(null) }
    var msg by remember { mutableStateOf("") }
    fun take(text: String) { ParentPairing.parse(text)?.let { secret = it; msg = "" } ?: run { msg = "That isn't a ShieldLark pairing code. Check it and try again." } }
    val scan = rememberLauncherForActivityResult(ScanContract()) { r -> r.contents?.takeIf { it.isNotBlank() }?.let { take(it) } }
    BackHandler { onBack() }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("This is the parent's phone", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        if (msg.isNotEmpty()) Small(msg, error = true)

        SectionCard("Help reset a PIN") {
            if (children.isEmpty()) Small("Pair a child's phone below first.")
            children.forEach { c -> Row(verticalAlignment = Alignment.CenterVertically) {
                Text(raw(c.name), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                TextButton({
                    msg = ""; request = ""; answer = null
                    if (act != null) ParentalRecovery.confirmScreenLock(act, "Help reset a parental PIN", { helping = c }, { msg = it })
                }) { Text("Reset PIN") }
                TextButton({ ParentalRecovery.removeChild(c.id); children = ParentalRecovery.children; if (helping?.id == c.id) helping = null }) { Text("Remove") }
            } }
            helping?.let { h ->
                Text("Type the number shown on ${h.name}. The answer lets whoever holds that phone choose a new PIN, so only do this if you are holding it or a parent is.", style = MaterialTheme.typography.bodyMedium)
                DigitsField(request, "8 digits from the child's phone", 8) { request = it; answer = null }
                Button(enabled = request.length == 8, onClick = { answer = ParentalRecovery.answerFor(h.id, request); if (answer == null) msg = "This pairing can't be read any more. Remove it and pair again." }) { Text("Get the answer") }
                answer?.let { Text("Type this on the child's phone:"); BigCode(ParentPairing.spaced(it)) }
            }
        }

        SectionCard("Pair a child's phone") {
            Small("On the child's phone: ShieldLark, Parental Controls, Safety, \"Pair a parent's phone\".")
            val s = secret; val n = pairNumber
            if (n != null) {
                Text("Type this on the child's phone to finish:"); BigCode(ParentPairing.spaced(n))
                TextButton({ pairNumber = null }) { Text("Done") }
            } else if (s == null) {
                Button({ scan.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("Scan the code on the child's phone").setBeepEnabled(false).setOrientationLocked(false)) }) { Text("Scan the code") }
                OutlinedTextField(typed, { typed = it.take(60) }, label = { Text("Or type the code") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                if (typed.isNotBlank()) OutlinedButton({ take(typed) }) { Text("Use this code") }
            } else {
                OutlinedTextField(name, { name = it.take(40) }, label = { Text("Whose phone is it?") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Button({
                    if (ParentalRecovery.addChild(s, name)) { pairNumber = ParentPairing.confirmNumber(s); children = ParentalRecovery.children; secret = null; typed = ""; name = "" }
                    else msg = "You can pair up to 6 phones. Remove one first."
                }) { Text("Pair") }
            }
        }

        if (Edition.FULL) SectionCard("Phones that keep you posted") {
            var phones by remember { mutableStateOf<List<ReportingPhone>?>(null) }
            var err by remember { mutableStateOf("") }
            LaunchedEffect(Unit) { ParentalWatch.reportingPhones().onSuccess { phones = it }.onFailure { err = it.message ?: "Could not load." } }
            val list = phones
            when {
                err.isNotEmpty() -> Small(err, error = true)
                list == null -> Small("Loading...")
                list.isEmpty() -> Small("None yet. Turn on \"Tell the parents in my ShieldLark family\" on the child's phone (Safety tab).")
                else -> list.forEach { p ->
                    Text(raw(p.name), fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium)
                    Small("Last checked in ${DateUtils.getRelativeTimeSpanString(p.lastSeen)}." +
                        (if (p.paused) " Paused: its notice was hidden." else "") + if (p.offSwitches.isNotEmpty()) " Off at that time: ${p.offSwitches.joinToString(", ")}." else "")
                }
            }
            Small("Alerts from these phones arrive as notifications and are listed under Caregiver.")
        }
        TextButton(onBack) { Text("Back") }
    }
}

/** The honest state of the web filter. Checked again every 15 seconds while it is on the screen. */
@Composable
fun rememberWebFilterState(vararg changes: Any?): State<WebFilterState> {
    val ctx = LocalContext.current.applicationContext
    val connected by VigilAccessibilityService.connected.collectAsState()
    return produceState(WebFilterCheck.quick(ctx), connected, *changes) {
        value = WebFilterCheck.quick(ctx)
        while (true) { value = WebFilterCheck.run(ctx); delay(15_000) }
    }
}

@Composable
fun WebFilterStatusCard(state: WebFilterState) {
    val ctx = LocalContext.current
    if (state == WebFilterState.OFF) return
    val good = state == WebFilterState.EVERY_APP
    val (title, body) = when (state) {
        WebFilterState.EVERY_APP -> "Filtering apps and browsers on this phone" to "ShieldLark just checked that this phone's lookups pass through its filter. A browser or app that uses its own encrypted lookups can still get around it."
        WebFilterState.CHECKING -> "Checking..." to "ShieldLark is testing whether this phone's lookups really reach its filter."
        WebFilterState.BROWSERS -> "Only the main browsers are filtered" to "ShieldLark reads the address bar in Chrome, Samsung Internet, Edge, Brave, Firefox, Opera and DuckDuckGo. Other apps are not filtered, and Safe Search and YouTube Restricted Mode are not working."
        WebFilterState.NOT_IN_PLAN -> "Not filtering" to "Website filtering needs the Family plan."
        else -> "Nothing is being filtered" to "The filter is switched on, but it can't work until Network Guard or ShieldLark's accessibility access is on."
    }
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = when { good -> MaterialTheme.colorScheme.secondaryContainer; state == WebFilterState.CHECKING -> MaterialTheme.colorScheme.surfaceVariant; else -> MaterialTheme.colorScheme.errorContainer })) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(body, style = MaterialTheme.typography.bodySmall)
            if (state == WebFilterState.BROWSERS || state == WebFilterState.NOT_FILTERING) {
                if (WebFilterCheck.privateDnsProvider(ctx)) {
                    Text("Android's Private DNS is set to its own provider, which goes around ShieldLark's filter. Set it to Automatic or Off.", style = MaterialTheme.typography.bodySmall)
                    Button({ runCatching { ctx.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } }) { Text("Open network settings") }
                } else Button({ EventNav.request.value = "vpn" }) { Text("Open Network Guard") }
                if (state == WebFilterState.NOT_FILTERING) OutlinedButton({ SettingsGuard.allowForAWhile(); A11y.open(ctx) }) { Text("Turn on accessibility access") }
            }
        }
    }
}

@Composable
fun ListCreditsDialog(onDismiss: () -> Unit) {
    val text by produceState("") { value = withContext(Dispatchers.IO) { ContentFilter.credits() } }
    AlertDialog(onDismissRequest = onDismiss, title = { Text("Where the lists come from") }, text = { Text(text, Modifier.verticalScroll(rememberScrollState()), style = MaterialTheme.typography.bodySmall) },
        confirmButton = { TextButton(onDismiss) { Text("Close") } })
}
