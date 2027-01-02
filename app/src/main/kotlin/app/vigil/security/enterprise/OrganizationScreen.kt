@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import android.os.Build
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.ui.Alignment
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.vigil.security.BuildConfig
import app.vigil.security.antitheft.DeviceAdmin
import app.vigil.security.core.Prefs
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.enterprise.Enrollment
import app.vigil.security.enterprise.FleetCommandVerifier
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.toggleRow
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

/**
 * Organization enrollment and status. Everything shown comes from [EnterpriseClient] / [Prefs] / the system;
 * enrolling, syncing and leaving call the real console API (https only).
 */
@Composable
fun OrganizationScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val enrolled by EnterpriseClient.enrolled.collectAsState()
    val policy by EnterpriseClient.policy.collectAsState()
    val lastError by EnterpriseClient.lastError.collectAsState()
    val lastErrorTemporary by EnterpriseClient.lastErrorTemporary.collectAsState()
    val lastOk by EnterpriseClient.lastOk.collectAsState()
    LaunchedEffect(Unit) { EnterpriseClient.loadLastOk(ctx) }
    val changes by FleetCommandVerifier.enrollmentChanges.collectAsState()
    val control = remember(changes, enrolled) { FleetCommandVerifier.enrollment(ctx) }
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }

    // Deep-link pre-fill (vigil://enroll?code=…&url=…): read once, then clear so it is not reused
    var url by remember { mutableStateOf(Prefs.pendingEnrollUrl.ifBlank { Prefs.orgUrl.ifBlank { BuildConfig.ENTERPRISE_URL } }) }
    var code by remember { mutableStateOf(Prefs.pendingEnrollCode) }
    var deviceName by remember { mutableStateOf(Build.MODEL ?: "Android device") }
    LaunchedEffect(Unit) { Prefs.pendingEnrollCode = ""; if (!Prefs.pendingEnrollUrl.isBlank()) Prefs.pendingEnrollUrl = "" }

    var busy by remember { mutableStateOf(false) }
    var trustOther by remember { mutableStateOf(false) }
    var msg by remember { mutableStateOf<String?>(null) }
    var confirmLeave by remember { mutableStateOf(false) }
    val lock = app.vigil.security.parental.rememberParentalLock()

    if (confirmLeave) {
        AlertDialog(
            onDismissRequest = { confirmLeave = false },
            title = { Text("Leave organization?") },
            text = { Text("Your administrator will lose visibility of this device and forced settings stop applying. Your local data is not deleted.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmLeave = false; busy = true
                    scope.launch {
                        withContext(Dispatchers.IO) { runCatching { EnterpriseClient.unenroll(ctx) } }
                        busy = false; msg = "You have left the organization"
                    }
                }) { Text("Leave") }
            },
            dismissButton = { TextButton(onClick = { confirmLeave = false }) { Text("Cancel") } },
        )
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Organization", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

        if (!enrolled) {
            SectionCard("Join with an enrollment code") {
                Text("Your administrator gives you a console address and a one-time code. Enrolling lets them see protection status and event counts (never message content), push policy, locate or message this phone, and lock or erase the ShieldLark vault. If you activate device admin, they can also lock or erase the whole phone.", style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(url, { url = it.trim() }, Modifier.fillMaxWidth(), label = { Text("Console URL (https://…)") }, singleLine = true, shape = RoundedCornerShape(14.dp), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
                if (!app.vigil.security.core.ServerTrust.isOfficial(url)) {
                    Text("This is not ShieldLark's own console (${app.vigil.security.core.ServerTrust.host(url).ifBlank { "no address" }}). Enroll only if your employer or administrator gave you this address: whoever runs it can see this phone's status and location and send it commands.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    Row(modifier = Modifier.toggleRow(trustOther, role = Role.Checkbox) { trustOther = it }, verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = trustOther, onCheckedChange = null, modifier = Modifier.padding(14.dp))
                        Text("My administrator gave me this address", style = MaterialTheme.typography.bodySmall)
                    }
                }
                OutlinedTextField(code, { code = it.trim().uppercase() }, Modifier.fillMaxWidth(), label = { Text("Enrollment code") }, singleLine = true, shape = RoundedCornerShape(14.dp))
                OutlinedTextField(deviceName, { deviceName = it }, Modifier.fillMaxWidth(), label = { Text("Device name") }, singleLine = true, shape = RoundedCornerShape(14.dp))
                Button(
                    onClick = {
                        msg = null
                        if (!url.startsWith("https://")) { msg = "The console URL must start with https://"; return@Button }
                        if (!app.vigil.security.core.ServerTrust.isOfficial(url) && !trustOther) { msg = "Confirm that your administrator gave you this console address"; return@Button }
                        // An organization can bring its own license, for a plan without parental controls.
                        lock.run("join an organization") { busy = true; scope.launch {
                            val r = withContext(Dispatchers.IO) { EnterpriseClient.enroll(ctx, url, code, deviceName.ifBlank { Build.MODEL ?: "Android device" }) }
                            busy = false
                            msg = r.fold({ "Enrolled in ${it.ifBlank { "the organization" }}" }, { it.message ?: "Enrollment failed" })
                            if (r.isSuccess) code = ""
                        } }
                    },
                    enabled = !busy && code.isNotBlank() && url.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    if (busy) { CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp); Spacer(Modifier.width(8.dp)) }
                    Text(if (busy) "Enrolling…" else "Enroll this device")
                }
            }
        } else {
            if (control == Enrollment.UNCONFIRMED) SectionCard("Does an organization manage this phone?") {
                Text("This phone was registered as \"${Prefs.orgName.ifBlank { "unnamed" }}\" before ShieldLark kept a record of who may control it. Until you answer, nobody can lock, erase, locate or message it from the console.", style = MaterialTheme.typography.bodySmall)
                Text("Say yes only if your work or school gave you an enrollment code and you typed it here.", style = MaterialTheme.typography.bodySmall)
                Button({ FleetCommandVerifier.setEnrollment(ctx, Enrollment.ORGANIZATION); msg = "Confirmed. Your administrator can manage this phone." }, shape = RoundedCornerShape(14.dp)) { Text("Yes, my organization manages it") }
                OutlinedButton({ FleetCommandVerifier.setEnrollment(ctx, Enrollment.PERSONAL); msg = "This is a personal phone. Nobody can control it from the console." }, shape = RoundedCornerShape(14.dp)) { Text("No, it is my own phone") }
            }
            if (control == Enrollment.PERSONAL) SectionCard("This is a personal phone") {
                Text("It is registered with ShieldLark for your plan only. Nobody can lock, erase, locate, ring or message it from the console. This phone itself refuses such commands.", style = MaterialTheme.typography.bodySmall)
            }
            SectionCard(Prefs.orgName.ifBlank { "Enrolled" }) {
                Text("Console: ${EnterpriseClient.baseUrl()}", style = MaterialTheme.typography.bodySmall)
                Text(
                    if (lastOk == 0L) "Not checked in yet" else "Last check-in: ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(lastOk))}",
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(
                    if (Prefs.orgLastSync == 0L) "No events synced yet" else "Events synced up to ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(Prefs.orgLastSync))}",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                lastError?.let {
                    Text(if (lastErrorTemporary) it else "Check-in problem: $it", style = MaterialTheme.typography.bodySmall,
                        color = if (lastErrorTemporary) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error)
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Button({ EnterpriseClient.syncNow(ctx); msg = "Sync queued — it runs as soon as you are online" }, shape = RoundedCornerShape(14.dp)) { Text("Sync now") }
                    OutlinedButton({ lock.run("disconnect this phone from ShieldLark's server") { confirmLeave = true } }, enabled = !busy, shape = RoundedCornerShape(14.dp)) { Text("Leave") }
                }
            }
            SectionCard("Policy from your administrator") {
                val forced = policy.forceSettings.filterValues { it }.keys
                if (forced.isEmpty()) Text("No settings are forced.", style = MaterialTheme.typography.bodySmall)
                else forced.forEach { Bullet("$it is forced on") }
                Bullet(if (policy.allowUserDisable) "You may turn forced protections off" else "Forced protections are locked")
                Bullet("Telemetry every ${policy.telemetryIntervalMin} min")
                Bullet(if (policy.shareIndicators) "Hashed sender / host indicators of high-risk events are shared" else "No indicators are shared")
                if (policy.minVersionCode > BuildConfig.VERSION_CODE) Bullet("Requires a newer ShieldLark (version code ${policy.minVersionCode}, installed ${BuildConfig.VERSION_CODE})", MaterialTheme.colorScheme.error)
            }
            SectionCard("What your administrator sees") {
                val accessibility = remember(tick) { runCatching { OverlayGuard.isAccessibilityEnabled(ctx) }.getOrDefault(false) }
                val listener = remember(tick) { runCatching { OverlayGuard.isNotificationListenerEnabled(ctx) }.getOrDefault(false) }
                Text("Counts of events by type and severity, and these on/off states (no content, numbers or URLs):", style = MaterialTheme.typography.bodySmall)
                Bullet("Call screening: ${if (Prefs.callScreening && ctx.hasScreeningRole()) "on" else "off"}")
                Bullet("SMS screening: ${if (Prefs.smsScreening) "on" else "off"}")
                Bullet("Notification screening: ${if (listener) "on" else "off"}")
                Bullet("Overlay guard: ${if (Prefs.overlayGuard && accessibility) "on" else "off"}")
                Bullet("Vault: ${if (runCatching { VaultStore.exists() }.getOrDefault(false)) "created" else "not created"}")
            }
        }

        // Anti-theft device admin: real system state, real system activation screen
        SectionCard("Anti-theft (device admin)") {
            val adminActive = remember(tick) { DeviceAdmin.isActive(ctx) }
            Text(
                if (control != Enrollment.ORGANIZATION) "This matters only if an organization manages this phone. It lets that organization lock or wipe the phone if it is lost."
                else if (adminActive) "Active — an enrolled organization can remotely lock or wipe this phone if it is lost."
                else "Not active. Activating lets an enrolled organization remotely lock or wipe this phone. Android asks you to confirm.",
                style = MaterialTheme.typography.bodySmall,
            )
            if (!adminActive) OutlinedButton({ ctx.safeStart(DeviceAdmin.requestActivationIntent(ctx)) }, shape = RoundedCornerShape(14.dp)) { Text("Activate device admin") }
            else OutlinedButton({ ctx.safeStart(android.content.Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS)) }, shape = RoundedCornerShape(14.dp)) { Text("Manage in system settings") }
        }

        msg?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.primary) }
    }
}
