@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import android.Manifest
import app.vigil.security.family.receivesSos
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Prefs
import app.vigil.security.driving.DriveMonitorService
import app.vigil.security.family.Caregiver
import app.vigil.security.family.CaregiverState
import app.vigil.security.ui.SectionCard
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.spoken
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

private fun whenText(ts: Long) = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(ts))

/** Caregiver mode: protect a parent from scams; or, if you look after someone, see their alerts. */
@Composable
fun CaregiverScreen() {
    val scope = rememberCoroutineScope()
    var share by remember { mutableStateOf(Prefs.caregiverShare) }
    var states by remember { mutableStateOf<List<CaregiverState>>(emptyList()) }
    var msg by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(true) }
    fun reload() { scope.launch { loading = true; Caregiver.load().onSuccess { states = it; msg = null }.onFailure { msg = it.message }; loading = false } }
    val gate = app.vigil.security.guardian.rememberProtectionGate()
    fun setShare(want: Boolean) { scope.launch { Caregiver.setConsent(want).onSuccess { n -> share = want; msg = if (want && n == 0) "On, but no other phone in your family can receive alerts yet. Phones with ShieldLark from Google Play can't." else if (want) "On. Your family will be told about serious scams." else "Off. Nothing is shared."; reload() }.onFailure { msg = it.message } } }
    LaunchedEffect(Unit) { reload() }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Caregiver mode", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionCard("Let my family help protect me") {
            Text("When ShieldLark blocks or flags a serious scam call, text, link or fake voice on THIS phone, your ShieldLark family gets an alert so someone can call you before money moves. They see what kind of threat and the number — never your messages.", style = MaterialTheme.typography.bodySmall)
            Row(modifier = Modifier.toggleRow(share) { want -> if (want) setShare(true) else gate.turnOff(app.vigil.security.guardian.GateItem.FAMILY_SHARING) { setShare(false) } }, verticalAlignment = Alignment.CenterVertically) {
                Text("Share scam alerts with my family", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                Switch(checked = share, onCheckedChange = null)
            }
            Text("Only you can turn this on or off for your own phone.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        key(share) { app.vigil.security.guardian.FamilyNoticeCard() }
        msg?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall) }
        if (loading) LinearProgressIndicator(Modifier.fillMaxWidth())
        for (s in states) {
            SectionCard("${s.familyName}: people you look after") {
                if (s.protectedNames.isEmpty()) Text("No one in this family has turned on caregiver mode yet. Ask them to open this screen on their phone.", style = MaterialTheme.typography.bodySmall)
                else Text("Sharing alerts with you: " + s.protectedNames.joinToString(", "), style = MaterialTheme.typography.bodyMedium)
                if (s.alerts.isNotEmpty()) HorizontalDivider()
                s.alerts.take(15).forEach { a ->
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("${a.deviceName}: ${a.title}", fontWeight = FontWeight.Medium, color = if (a.severity == "CRITICAL") Color(0xFFC62828).readable() else MaterialTheme.colorScheme.onSurface)
                            Text(listOfNotNull(whenText(a.ts), a.detail).joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (!a.acked) TextButton(onClick = { scope.launch { Caregiver.ack(s.familyId, a.id); reload() } }) { Text("I called") } else Text("Handled", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
    }
}

/** Drive detection, crash detection and the family's drive reports. */
@Composable
fun DrivingScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val running by DriveMonitorService.running.collectAsState()
    val status by DriveMonitorService.status.collectAsState()
    val live by DriveMonitorService.live.collectAsState()
    var drives by remember { mutableStateOf<List<JsonObject>>(emptyList()) }
    var msg by remember { mutableStateOf<String?>(null) }
    fun toggle(on: Boolean) { Prefs.driveDetection = on; if (on) { if (!DriveMonitorService.start(ctx)) msg = status } else DriveMonitorService.stop(ctx) }
    val perm = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { r -> if (r[Manifest.permission.ACCESS_FINE_LOCATION] == true) toggle(true) else msg = "Location permission is required." }
    if (app.vigil.security.edition.Edition.FULL) LaunchedEffect(Unit) {
        Caregiver.myFamilyIds().onSuccess { fams -> fams.firstOrNull()?.let { (id, _) -> Caregiver.loadDrives(id).onSuccess { drives = it } } }
    }
    var metric by remember { mutableStateOf(app.vigil.security.core.Prefs.unitsMetric) }
    var mayText by remember { mutableStateOf(app.vigil.security.sos.SosManager.hasPermissions(ctx)) }
    val sms = app.vigil.security.ui.rememberPermissionAsk { mayText = app.vigil.security.sos.SosManager.hasPermissions(ctx) }
    val members = if (app.vigil.security.edition.Edition.FULL) app.vigil.security.family.FamilyLocationStore.members.collectAsState().value else emptyList()
    val lock = app.vigil.security.parental.rememberParentalLock()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Driving safety", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionCard("Drive & crash detection") {
            Text("ShieldLark notices when you're driving, records a summary (distance, top speed, hard braking), and watches for a crash: a hard impact plus a sudden stop. If it detects one you get 30 seconds to say you're OK; otherwise " + (if (app.vigil.security.edition.Edition.FULL) "your family is alerted with your location." else "your SOS contacts get a text, with your location if you allowed that on the SOS screen. Trips stay on this phone."), style = MaterialTheme.typography.bodySmall)
            if (!app.vigil.security.edition.Edition.FULL && Prefs.sosContacts.isEmpty()) {
                Text("You have no SOS contacts yet, so nobody would be told about a crash.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                OutlinedButton({ app.vigil.security.ui.EventNav.request.value = "sos" }) { Text("Add an SOS contact") }
            }
            if (app.vigil.security.edition.Edition.FULL && Prefs.sosContacts.isEmpty() && members.none { it.receivesSos() }) {
                Text("Nobody would be texted about a crash: add an SOS contact, or a family member with a phone number.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                OutlinedButton({ app.vigil.security.ui.EventNav.request.value = "sos" }) { Text("Add an SOS contact") }
            }
            if (!mayText) {
                Text("Nobody can be texted: allow text messages for ShieldLark.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                if (sms.blocked) app.vigil.security.ui.PermissionBlocked("SMS") else OutlinedButton({ sms.ask(Manifest.permission.SEND_SMS) }) { Text("Grant permission") }
            }
            Text("Crash alerts require a visible cancellation prompt. If that prompt is blocked, no automatic SOS will be sent.",
                style = MaterialTheme.typography.bodySmall)
            if (!app.vigil.security.core.Notifier.canAlert(ctx)) {
                Text("Crash alerts are paused. Allow notifications and enable the Alerts channel so you can cancel a false alarm.",
                    color = MaterialTheme.colorScheme.error)
                OutlinedButton({ ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, ctx.packageName)) }) { Text("Notification settings") }
            }
            val answering by DriveMonitorService.questionOpen.collectAsState()
            if (answering) {
                Text("Possible crash. Are you OK?", Modifier.announced(), color = MaterialTheme.colorScheme.error)
                fun answer(action: String) { ctx.startService(android.content.Intent(ctx, DriveMonitorService::class.java).setAction(action)) }
                Button({ answer(DriveMonitorService.ACTION_OK) }) { Text("I'm OK") }
                OutlinedButton({ answer(DriveMonitorService.ACTION_HELP) }) { Text("I need help") }
            }
            if (app.vigil.security.edition.Edition.FULL) {
                var share by remember { mutableStateOf(Prefs.shareDrivesSince > 0L) }
                val canShare = Prefs.familyLocationSharing
                val shareRow = if (canShare) Modifier.toggleRow(share) {
                    share = it
                    Prefs.shareDrivesSince = if (it) System.currentTimeMillis() else 0L
                } else Modifier
                Row(shareRow.heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("Share new drive summaries with my families", Modifier.weight(1f))
                    Switch(checked = share && canShare, enabled = canShare, onCheckedChange = null)
                }
                Text("Requires family location sharing. Only new trips include distance, speed and driving scores. No route is uploaded.",
                    style = MaterialTheme.typography.bodySmall)
            }
            Row(modifier = Modifier.toggleRow(running) { want ->
                    if (!want) lock.run("turn off drive and crash detection") { toggle(false) }
                    else if (DriveMonitorService.hasPermission(ctx)) toggle(true)
                    else perm.launch(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.POST_NOTIFICATIONS))
                }.spoken("Drive & crash detection"), verticalAlignment = Alignment.CenterVertically) {
                Text(if (running) "On — $status" else "Off", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                Switch(checked = running, onCheckedChange = null)
            }
            Text(if (app.vigil.security.edition.Edition.FULL) "Uses GPS only while on. For best results allow location \"All the time\" in Android settings and exempt ShieldLark from battery optimization." else "Uses GPS only while on. After the phone restarts, open ShieldLark once to start it again.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            msg?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            UnitsPicker { metric = it }
        }
        live?.let { d -> SectionCard("Driving now") {
            metric.let { }
            Text("${app.vigil.security.core.Units.speed(d.kmh)} · ${app.vigil.security.core.Units.distance(d.distanceKm)} so far", style = MaterialTheme.typography.titleMedium)
            Text("Top ${app.vigil.security.core.Units.speed(d.maxKmh)} · hard brakes ${d.hardBrakes} · hard accelerations ${d.hardAccels}", style = MaterialTheme.typography.bodySmall)
        } }
        if (app.vigil.security.edition.Edition.FULL) SectionCard("Family drive reports") {
            metric.let { }
            if (drives.isEmpty()) Text("No drives yet. Reports appear here after a trip of at least ${if (metric) "1 km" else "half a mile"}.", style = MaterialTheme.typography.bodySmall)
            drives.take(15).forEach { d ->
                val g = { k: String -> d[k]?.jsonPrimitive?.doubleOrNull ?: 0.0 }
                val score = d["score"]?.jsonPrimitive?.intOrNull ?: 0
                Column {
                    Text("${d["device_name"]?.jsonPrimitive?.contentOrNull ?: "Driver"} · ${whenText(g("started_at").toLong())}", fontWeight = FontWeight.Medium)
                    Text("${app.vigil.security.core.Units.distance(g("distance_km"))} · top ${app.vigil.security.core.Units.speed(g("max_kmh"))} · ${g("hard_brakes").toInt()} hard brakes · safety score $score", style = MaterialTheme.typography.bodySmall,
                        color = if (score < 60) Color(0xFFC62828).readable() else MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

/** Miles or kilometers for speed and distance everywhere in Vigil. */
@Composable
fun UnitsPicker(onChange: (Boolean) -> Unit = {}) {
    var metric by remember { mutableStateOf(app.vigil.security.core.Prefs.unitsMetric) }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text("Units", Modifier.weight(1f).align(Alignment.CenterVertically), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
        FilterChip(selected = !metric, onClick = { metric = false; app.vigil.security.core.Prefs.unitsMetric = false; onChange(false) }, label = { Text("Miles (mph)") })
        FilterChip(selected = metric, onClick = { metric = true; app.vigil.security.core.Prefs.unitsMetric = true; onChange(true) }, label = { Text("Kilometers (km/h)") })
    }
}
