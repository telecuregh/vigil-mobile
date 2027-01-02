package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.WorkspacePremium
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.license.Licensing
import app.vigil.security.license.Tier
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.expands
import app.vigil.security.ui.SectionCard
import androidx.activity.compose.rememberLauncherForActivityResult
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import app.vigil.security.enterprise.EnterpriseClient
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.announced

/** Wraps a premium screen: shows the paywall on the free tier, the content otherwise. */
@Composable
fun Gated(feature: Licensing.Feature, content: @Composable () -> Unit) {
    val lic by Licensing.current.collectAsState()
    when {
        Licensing.has(feature) -> content()
        app.vigil.security.core.IntegrityGuard.tampered -> SectionCard("App verification failed") {
            Text("Install the official ShieldLark app to activate this plan.")
        }
        feature == Licensing.Feature.VAULT && app.vigil.security.vault.VaultStore.exists() -> {
            // Existing local data remains recoverable with the normal vault unlock checks.
            VaultRecovery()
        }
        lic != null && !lic!!.expired && lic!!.tier.rank >= feature.plan.rank -> {
            val ctx = LocalContext.current
            val scope = rememberCoroutineScope()
            var busy by remember { mutableStateOf(false) }
            var failed by remember { mutableStateOf(false) }
            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
                SectionCard("Restore paid access") {
                    Text("Connect to the internet to activate your plan.")
                    Button({
                        busy = true
                        scope.launch {
                            try {
                                EnterpriseClient.revalidateLicense(ctx)
                                failed = !Licensing.has(feature)
                            } finally { busy = false }
                        }
                    }, enabled = !busy) { Text(if (busy) "Working…" else "Try again") }
                    if (failed) Text("Could not confirm access for this phone. Please try again.", Modifier.announced())
                }
            }
        }
        else -> Paywall(feature)
    }
}

// Legacy Privacy licenses remain valid, but Premium is the first current offer for these features.
private val Licensing.Feature.offeredPlan: Tier
    get() = if (plan == Tier.PRIVACY) Tier.PREMIUM else plan

fun planPrefix(f: Licensing.Feature): String = if (Licensing.has(f)) "" else "${f.offeredPlan.label} plan — "

@Composable
fun Paywall(feature: Licensing.Feature, embedded: Boolean = false) {
    val ctx = LocalContext.current; val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }; var msg by remember { mutableStateOf<String?>(null) }
    var compare by rememberSaveable(feature) { mutableStateOf(false) }
    androidx.activity.compose.BackHandler(compare) { compare = false }
    // An embedded prompt uses its parent's scroll range (Family, including a plan change).
    val layout = if (embedded) Modifier.fillMaxWidth() else Modifier.fillMaxSize().verticalScroll(rememberScrollState())
    if (compare) {
        Column(layout.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            PlanPicker(Licensing.tier, feature.offeredPlan, onClose = { compare = false })
        }
        return
    }
    Column(layout.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Icon(Icons.Filled.WorkspacePremium, null, Modifier.size(40.dp), tint = MaterialTheme.colorScheme.primary)
        val current = Licensing.tier
        val offered = feature.offeredPlan
        Text(feature.label, modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text("Included with ShieldLark ${offered.label} and higher plans", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold)
        if (current != Tier.FREE) Text("Your current plan is ShieldLark ${current.label}.")
        if (!Licensing.paid && offered.rank <= Tier.PREMIUM.rank) SectionCard("Try Premium free for 7 days") {
            Text("One trial per phone. No card or account needed. You return to Free after 7 days.", style = MaterialTheme.typography.bodyMedium)
            Button({
                if (busy) return@Button; busy = true; msg = "Starting your trial…"
                scope.launch { EnterpriseClient.startTrial(ctx).onSuccess { msg = "Your 7-day trial has started." }.onFailure { msg = it.message ?: "Could not start the trial." }; busy = false }
            }, Modifier.fillMaxWidth(), enabled = !busy) { Text("Start my free trial") }
            msg?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall) }
        }

        var activate by remember { mutableStateOf(false) }
        OutlinedButton({ activate = !activate }, Modifier.fillMaxWidth().expands(activate)) {
            Text(if (activate) "Hide activation" else "Already have a license or QR code?")
        }
        if (activate) {
            Text("Connect to the internet to activate your plan.", style = MaterialTheme.typography.bodySmall)
            LicenseEntry()
        }
        TextButton({ compare = true }, Modifier.fillMaxWidth()) { Text("Compare plans") }
    }
}

@Composable
fun LicenseEntry() {
    val lic by Licensing.current.collectAsState()
    var key by remember { mutableStateOf("") }; var msg by remember { mutableStateOf<String?>(null) }
    var email by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var access by remember { mutableStateOf(app.vigil.security.core.Prefs.accessStatus) }

    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val lock = app.vigil.security.parental.rememberParentalLock()
    var busy by remember { mutableStateOf(false) }
    // Activation goes through the console: it enrolls this device there and enforces one-device-per-license.
    // A short code (SHIELDLARK-XXXX-XXXX-XXXX) is first swapped for its full key.
    fun activate(input: String) {
        val k = input.trim()
        if (busy || k.isBlank()) return
        // Another license can be for a plan without parental controls, which would switch them off.
        lock.run("change the license") { busy = true; msg = "Activating…"; scope.launch {
            val code = if (k.length <= 40) app.vigil.security.license.LicenseCode.normalize(k) else null
            (if (code != null) EnterpriseClient.redeemCode(ctx, code) else EnterpriseClient.activateLicense(ctx, k))
                .onSuccess { msg = "Activated: ${it.tier.label}. This phone is now registered"; key = "" }
                .onFailure { msg = it.message ?: "Activation failed" }
            busy = false
        } }
    }
    val scanner = rememberLauncherForActivityResult(ScanContract()) { res ->
        val c = res.contents?.trim()
        if (!c.isNullOrBlank()) activate(c)
    }
    // While a request is waiting, check every few seconds so full access turns on right after the admin grants it.
    LaunchedEffect(access, lic) {
        if (access != "pending" || lic != null) return@LaunchedEffect
        while (true) {
            EnterpriseClient.requestAccess(ctx, request = false).onSuccess { r ->
                access = r.status
                if (r.activated) msg = "Approved: full access is on for this phone"
            }
            if (access != "pending" || Licensing.current.value != null) break
            kotlinx.coroutines.delay(8_000)
        }
    }

    app.vigil.security.license.StorePlans.Panel()
    SectionCard("License") {
        lic?.let { l ->
            Text("${l.tier.label}${if (l.seats > 1) " · ${l.seats} devices" else ""}${if (l.name.isNotBlank()) " · ${l.name}" else ""}", fontWeight = FontWeight.SemiBold)
            Text("Paid tools need online verification at least every 30 days, including perpetual plans. Existing vault data remains available for recovery.")
            Licensing.recheckBy()?.let { Text("Verify online by "+DateFormat.getDateInstance().format(Date(it))) }
            Text(if (l.perpetual) "No expiry date" else (if (l.expired) "Expired " else "Valid until ") + DateFormat.getDateInstance().format(Date(l.expiryMillis)), style = MaterialTheme.typography.bodySmall, color = if (l.expired) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
            Text("ID ${l.id}", style = MaterialTheme.typography.labelSmall)
            if (l.name == "ShieldLark trial" && !l.expired) Text("Free trial: ${((l.expiryMillis - System.currentTimeMillis()) / 86_400_000L + 1).coerceAtLeast(0)} day(s) left. Your phone returns to the free plan afterward.", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
            OutlinedButton({ lock.run("remove the license") { Licensing.deactivate(); app.vigil.security.parental.ParentalWatch.checkSoon(); msg = "License removed" } }) { Text("Remove license") }
        }
        Button(
            onClick = { try { scanner.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("Scan the ShieldLark license QR code").setBeepEnabled(false).setOrientationLocked(false)) } catch (e: Exception) { msg = "QR scanner unavailable: ${e.message}" } },
            enabled = !busy, modifier = Modifier.fillMaxWidth()
        ) { Text("Scan license QR") }
        OutlinedTextField(key, { key = it; msg = null }, Modifier.fillMaxWidth(), label = { Text("Code or license key") }, placeholder = { Text("SHIELDLARK-XXXX-XXXX-XXXX") }, minLines = 1, maxLines = 4)
        OutlinedButton(
            onClick = { activate(key) },
            enabled = key.isNotBlank() && !busy,
            modifier = Modifier.fillMaxWidth()
        ) { Text("Activate") }
        msg?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.primary) }
    }

    if (lic == null) SectionCard("No code yet?") {
        when (access) {
            "pending" -> Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp); Spacer(Modifier.width(10.dp))
                Text("Request sent. Full access turns on by itself as soon as it's approved: keep this open, or come back later.", style = MaterialTheme.typography.bodySmall)
            }
            else -> {
                Text("Ask the ShieldLark team for access. This phone appears on their list; once they approve it, your plan turns on here by itself.", style = MaterialTheme.typography.bodySmall)
                when (access) {
                    "declined" -> Text("Your last request wasn't approved. You can ask again, or use a code.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    "revoked" -> Text("Access for this phone was turned off. Contact support if you think that's a mistake.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    "expired" -> Text("The access you were given has ended. You can ask again.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    "banned" -> Text("This phone has been blocked from ShieldLark plans. Contact support if you think that's a mistake.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
                if (access != "banned") OutlinedTextField(name, { name = it.take(60) }, Modifier.fillMaxWidth(), label = { Text("Your name (optional)") }, singleLine = true)
                if (access != "banned") OutlinedTextField(email, { email = it }, Modifier.fillMaxWidth(), label = { Text("Your email (optional)") }, singleLine = true)
                if (access != "banned") OutlinedButton(
                    onClick = {
                        val e = email.trim()
                        if (e.isNotBlank() && !android.util.Patterns.EMAIL_ADDRESS.matcher(e).matches()) { msg = "That email address does not look right."; return@OutlinedButton }
                        busy = true
                        scope.launch {
                            EnterpriseClient.requestAccess(ctx, request = true, email = e, name = name).onSuccess { r -> access = r.status; if (r.activated) msg = "Approved: full access is on for this phone" }
                                .onFailure { msg = it.message ?: "Couldn't send the request" }
                            busy = false
                        }
                    },
                    enabled = !busy, modifier = Modifier.fillMaxWidth()
                ) { Text("Request access") }
                Text("Sends only this phone's model, Android and app version, and the name and email if you add them.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}
