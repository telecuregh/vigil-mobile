@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.guardian

import android.Manifest
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import app.vigil.security.i18n.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Prefs
import app.vigil.security.license.Licensing
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.screens.rememberOnResume
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import app.vigil.security.ui.spoken
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.asHeading

/** Protection watch: what stopped and how to fix it, Bank pause, family notices, and what Advanced Protection changes. */
@Composable
fun GuardianScreen(onBack: () -> Unit = {}) {
    val ctx = LocalContext.current
    val recovery by SelfCare.latest.collectAsState()
    val stops by Guardian.stops.collectAsState()
    var tick by remember { mutableIntStateOf(0) }
    var readings by remember { mutableStateOf<List<Reading>?>(null) }
    rememberOnResume { tick++; Guardian.checkSoon(ctx) }
    LaunchedEffect(tick, stops) { readings = withContext(Dispatchers.IO) { PhoneReader.readAll(ctx) } }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
            Text("Protection watch", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }
        if (stops.isNotEmpty()) SectionCard("Needs your attention") { stops.forEach { StopRow(it, leave = true) } }
        SectionCard("Automatic recovery") {
            val report = recovery
            if (report == null) Text("Checking background services…") else {
                if (report.lines.isEmpty()) Text("No eligible background checks were available.")
                report.lines.forEach { Bullet(it) }
                Text("Last check · " + android.text.format.DateFormat.getTimeFormat(ctx).format(java.util.Date(report.at)))
                Text("Confirmed recoveries · ${report.restored}")
                Text(if (report.lessons >= 0) "Local message examples · ${report.lessons}" else "Local examples unavailable")
                Text("A schedule confirms Android has a job queued. It cannot confirm every message was checked.",
                    style = MaterialTheme.typography.bodySmall)
            }
            Button(onClick = { Guardian.checkRecovery(ctx,testModel=true) }) { Text("Check and repair") }
        }
        SectionCard("Working now") {
            val r = readings
            val working = r.orEmpty().filter { it.state == State.WORKING }
            when {
                r == null -> Text("Checking this phone...", style = MaterialTheme.typography.bodyMedium)
                working.isEmpty() -> Text("Nothing is running yet. Turn on the protections you want on the Protect tab.", style = MaterialTheme.typography.bodyMedium)
                else -> working.forEach { Bullet(it.protection.label) }
            }
            Text("If one of these stops, ShieldLark tells you once. ShieldLark can't tell you if it is force-stopped or removed.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        CallStoryCard(tick) { tick++ }
        BankPauseCard(tick) { tick++ }
        if (app.vigil.security.edition.Edition.FULL) FamilyNoticeCard()
        AdvancedProtectionCard(tick)
    }
}

/** For Home: nothing at all unless a protection has stopped. */
@Composable
fun ProtectionWatchCard(onOpen: () -> Unit) {
    val stops by Guardian.stops.collectAsState()
    if (stops.isEmpty()) return
    SectionCard(GuardianText.title(stops)) {
        if (stops.size == 1) StopRow(stops[0], leave = false)
        else { Text(GuardianText.list(stops.map { it.protection.label }) + ".", style = MaterialTheme.typography.bodyMedium); Button(onOpen, Modifier.fillMaxWidth()) { Text("See and fix") } }
    }
}

@Composable
private fun StopRow(s: Stop, leave: Boolean) {
    val ctx = LocalContext.current
    val lock = app.vigil.security.parental.rememberParentalLock()
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (leave) Text(s.protection.label, fontWeight = FontWeight.SemiBold)
        Text(GuardianText.detail(s), style = MaterialTheme.typography.bodyMedium)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            // Under Advanced Protection there is nothing Vigil can or should turn back on.
            if (s.why != Why.ADVANCED_PROTECTION) Button({ runCatching { ctx.startActivity(FixActivity.intent(ctx, s.protection)) } }) { Text(GuardianText.fixLabel(s)) }
            if (leave) TextButton({ lock.run("leave ${s.protection.label} off") { Guardian.leaveOff(ctx, s.protection) } }) { Text("Leave it off") }
        }
    }
}

@Composable
private fun CallStoryCard(tick: Int, refresh: () -> Unit) {
    val ctx = LocalContext.current
    val gate = rememberProtectionGate()
    var on by remember { mutableStateOf(CallStoryWatch.on) }
    val chains by CallStoryWatch.now.collectAsState()
    val missing = remember(tick, on) { CallStoryWatch.missing(ctx) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { refresh() }
    SectionCard("Call patterns") {
        Row(modifier = Modifier.toggleRow(on) { v -> gate.change(GateItem.CALL_STORY, v) { on = it; CallStoryWatch.on = it } }, verticalAlignment = Alignment.CenterVertically) {
            Text(when (missing) {
                CallStoryWatch.Missing.OFF -> "Switched off"
                CallStoryWatch.Missing.PHONE -> "Not working: ShieldLark needs the Phone, Call logs and Contacts permissions to know when a stranger calls"
                CallStoryWatch.Missing.LOCATION -> "Watching. Allow location all the time and ShieldLark also notices when a caller gets you to leave home."
                CallStoryWatch.Missing.NONE -> "Watching"
            }, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Switch(checked = on, onCheckedChange = null)
        }
        Text("When someone who is not in your contacts calls, ShieldLark watches what comes with it: how long you talk, whether you leave home on the line, gift cards, codes, cash, crypto and payments. When these line up like a real scam, it warns you. Your location and this list stay on this phone and are forgotten after a day.",
            style = MaterialTheme.typography.bodySmall)
        chains.forEach { c ->
            Text(c.title, fontWeight = FontWeight.SemiBold)
            c.steps.forEach { Bullet(it) }
            Text(c.advice, style = MaterialTheme.typography.bodyMedium)
        }
        if (chains.isNotEmpty()) FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            CallStoryWatch.strangers().takeLast(3).forEach { n -> OutlinedButton({ CallStoryWatch.know(ctx, n) }) { Text("I know $n") } }
            TextButton({ CallStoryWatch.forget() }) { Text("Clear this list") }
        }
        when (missing) {
            CallStoryWatch.Missing.PHONE -> Button({ ask.launch(arrayOf(Manifest.permission.READ_PHONE_STATE, Manifest.permission.READ_CALL_LOG, Manifest.permission.READ_CONTACTS)) }) { Text("Allow") }
            CallStoryWatch.Missing.LOCATION -> OutlinedButton({
                if (PhoneReader.has(ctx, Manifest.permission.ACCESS_FINE_LOCATION)) ask.launch(arrayOf(Manifest.permission.ACCESS_BACKGROUND_LOCATION))
                else ask.launch(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION))
            }) { Text("Allow location") }
            else -> Unit
        }
    }
}

@Composable
private fun BankPauseCard(tick: Int, refresh: () -> Unit) {
    val ctx = LocalContext.current
    val gate = rememberProtectionGate()
    var on by remember { mutableStateOf(GuardianPrefs.bankPause) }
    val missing = remember(tick, on) { BankPause.missing(ctx) }
    val canHangUp = remember(tick) { PhoneReader.has(ctx, Manifest.permission.ANSWER_PHONE_CALLS) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { refresh() }
    SectionCard("Bank pause") {
        Row(modifier = Modifier.toggleRow(on) { v -> gate.change(GateItem.BANK_PAUSE, v) { on = it; GuardianPrefs.bankPause = it } }, verticalAlignment = Alignment.CenterVertically) {
            Text(BankPause.missingText(missing), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Switch(checked = on, onCheckedChange = null)
        }
        Text("When you open a bank, payment or crypto app during a call from a number you haven't saved, ShieldLark shows one pause screen first. It never appears on calls with your contacts, and you can always continue. It covers phone calls, not calls inside apps like WhatsApp.",
            style = MaterialTheme.typography.bodySmall)
        when (missing) {
            BankPause.Missing.SCREEN_ACCESS -> Button({ app.vigil.security.core.A11y.open(ctx) }) { Text("Open Accessibility") }
            BankPause.Missing.PHONE, BankPause.Missing.CALL_LOG, BankPause.Missing.CONTACTS ->
                Button({ ask.launch(arrayOf(Manifest.permission.READ_PHONE_STATE, Manifest.permission.READ_CALL_LOG, Manifest.permission.READ_CONTACTS)) }) { Text("Allow") }
            else -> Unit
        }
        if (on && !canHangUp) OutlinedButton({ ask.launch(arrayOf(Manifest.permission.ANSWER_PHONE_CALLS)) }) { Text("Let ShieldLark's Hang up button end the call") }
    }
}

/** The separate yes for "protection was turned off" notices. Also meant for the Caregiver screen. */
@Composable
fun FamilyNoticeCard() {
    if (!Licensing.has(Licensing.Feature.CAREGIVER)) return
    val gate = rememberProtectionGate()
    var on by remember { mutableStateOf(GuardianPrefs.tellFamily) }
    val sharing = Prefs.caregiverShare
    SectionCard("Tell my family when protection stops") {
        Row(modifier = Modifier.toggleRow(on && sharing, enabled = sharing) { v -> gate.change(GateItem.FAMILY_PROTECTION, v) { on = it; GuardianPrefs.tellFamily = it } }.spoken("Tell my family when protection stops"), verticalAlignment = Alignment.CenterVertically) {
            Text(if (!sharing) "Turn on Caregiver sharing first" else if (on) "On" else "Off", Modifier.weight(1f), fontWeight = FontWeight.Medium)
            Switch(checked = on && sharing, onCheckedChange = null, enabled = sharing)
        }
        Text("If call, text, chat or screen protection or ShieldLark's alerts are turned off on this phone, your family gets a short notice saying which one, and whether you were on a call. Nothing else is sent. Only you can turn this on.",
            style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun AdvancedProtectionCard(tick: Int) {
    val ctx = LocalContext.current
    val on = remember(tick) { AdvancedProtection.isOn(ctx) }
    if (on != true) return
    val gone = remember(tick) { AdvancedProtection.affected(ctx) }
    SectionCard("Android's Advanced Protection is on") {
        if (gone.isEmpty()) Text("It protects this phone well, and it does not switch off anything in ShieldLark.", style = MaterialTheme.typography.bodyMedium)
        else {
            Text("It is a strong setting and worth keeping. These parts of ShieldLark don't work while it is on:", style = MaterialTheme.typography.bodyMedium)
            gone.forEach { Bullet("${it.name}. ${it.instead}") }
        }
        Text(AdvancedRules.STILL_WORKS, style = MaterialTheme.typography.bodySmall)
    }
}
