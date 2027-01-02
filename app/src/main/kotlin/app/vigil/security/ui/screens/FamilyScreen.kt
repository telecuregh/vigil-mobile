@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.raw
import android.Manifest
import android.content.pm.PackageManager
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
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Prefs
import android.content.Intent
import android.os.Build
import app.vigil.security.edition.Edition
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.family.FamilyLocationService
import app.vigil.security.family.FamilyLocationStore
import app.vigil.security.family.FamilyReturns
import app.vigil.security.family.FamilySharing
import app.vigil.security.family.ReturnPending
import app.vigil.security.family.ReturnQuestion
import app.vigil.security.ui.MainActivity
import app.vigil.security.license.Licensing
import app.vigil.security.license.Tier
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.EventRow
import app.vigil.security.ui.SectionCard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import app.vigil.security.ui.toggleRow
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

@Composable
fun FamilyScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val enrolled by EnterpriseClient.enrolled.collectAsState()
    val lock = app.vigil.security.parental.rememberParentalLock()
    val licState by Licensing.current.collectAsState()
    val hasFamilyPlan = licState?.let { !it.expired && (it.tier == Tier.FAMILY || it.tier == Tier.ENTERPRISE) } ?: false
    val events by EventLog.events.collectAsState()
    // One source of truth: the running location service (it also keeps Prefs.familyLocationSharing in sync).
    val sharing = if (Edition.FULL) FamilyLocationService.running.collectAsState().value else false
    val syncStatus = if (Edition.FULL) FamilyLocationService.syncStatus.collectAsState().value else ""
    val svcError = if (Edition.FULL) FamilyLocationService.lastError.collectAsState().value else null
    var locationStatus by remember { mutableStateOf<String?>(null) }
    var locationBusy by remember { mutableStateOf(false) }

    // FIX: Track whether location permission has been granted so we can gate UI actions on it.
    // The original code had an empty callback that silently ignored the permission result, meaning
    // the "Share now" button could crash when trying to access location without permission.
    var hasLocationPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        )
    }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
        // FIX: Actually handle the permission result by updating state.
        hasLocationPermission = results[Manifest.permission.ACCESS_FINE_LOCATION] == true ||
            results[Manifest.permission.ACCESS_COARSE_LOCATION] == true ||
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (!hasLocationPermission) {
            locationStatus = "Location permission denied. Enable it in Settings to share your location."
            Prefs.familyLocationSharing = false
        } else if (Edition.FULL) {
            FamilyLocationStore.ensureSelf(phone = Prefs.ownNumber)
            if (!FamilyLocationService.start(ctx)) locationStatus = "Failed: ${FamilyLocationService.lastError.value ?: "could not start sharing"}"
            EnterpriseClient.scheduleFamilyLocation(ctx)
        }
    }

    // Pending invite arriving from a deep link before enrollment
    var pendingToken by remember { mutableStateOf("") }
    var pendingUrl by remember { mutableStateOf("") }
    var trustOther by remember { mutableStateOf(false) }

    // Family self-service state (enrolled devices)
    var families by remember { mutableStateOf<List<JsonObject>>(emptyList()) }
    var familiesLoaded by remember { mutableStateOf(false) }
    var membersMap by remember { mutableStateOf<Map<Long, List<JsonObject>>>(emptyMap()) }
    var createName by remember { mutableStateOf("") }
    var joinToken by remember { mutableStateOf("") }
    var inviteEmail by remember { mutableStateOf("") }
    var inviteLink by remember { mutableStateOf<String?>(null) }
    var inviteForFamilyId by remember { mutableStateOf<Long?>(null) }
    var msg by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    val waiting by FamilyReturns.pending.collectAsState()
    val late by FamilySharing.late.collectAsState()
    var answered by remember { mutableStateOf<String?>(null) }

    // Consume deep-link prefs once
    LaunchedEffect(Unit) {
        FamilyReturns.load(ctx)
        val t = Prefs.pendingFamilyToken; val u = Prefs.pendingEnrollUrl
        if (t.isNotBlank()) { pendingToken = t; pendingUrl = u.ifBlank { app.vigil.security.BuildConfig.ENTERPRISE_URL }; Prefs.pendingFamilyToken = ""; Prefs.pendingEnrollUrl = "" }
    }

    // FIX: Wrap network calls in try-catch to prevent crashes when the screen opens and
    // EnterpriseClient encounters an error (e.g. no network, server unreachable, or GMS
    // unavailable for any location-related init).
    LaunchedEffect(enrolled) {
        if (!enrolled) return@LaunchedEffect
        try {
            val r = withContext(Dispatchers.IO) { EnterpriseClient.getMyFamilies() }
            r.getOrNull()?.let {
                families = it
                // Back in the family, or perhaps set up again: the check-in says which.
                if (it.isEmpty()) EnterpriseClient.syncNow(ctx) else FamilyReturns.waiting(ctx, false)
            }
        } catch (e: Exception) {
            msg = "Could not load family groups: ${e.message}"
        }
        familiesLoaded = true
    }

    // Load member lists for families where this device is admin
    LaunchedEffect(families) {
        if (families.isEmpty()) return@LaunchedEffect
        val newMap = mutableMapOf<Long, List<JsonObject>>()
        for (fam in families) {
            val famId = fam["id"]?.jsonPrimitive?.longOrNull ?: continue
            val isAdmin = fam["isOwner"]?.jsonPrimitive?.contentOrNull == "true" ||
                    fam["role"]?.jsonPrimitive?.contentOrNull == "admin"
            if (!isAdmin) continue
            try {
                withContext(Dispatchers.IO) { EnterpriseClient.getFamilyMembers(famId) }
                    .getOrNull()?.let { newMap[famId] = it }
            } catch (_: Exception) { /* skip this family's member list on error */ }
        }
        membersMap = newMap
    }

    fun reload() {
        scope.launch {
            try {
                val r = withContext(Dispatchers.IO) { EnterpriseClient.getMyFamilies() }
                r.getOrNull()?.let { families = it }
            } catch (e: Exception) {
                msg = "Could not refresh: ${e.message}"
            }
        }
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(if (Edition.FULL) "Family & location" else "Family", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

        when {
            // -- Unenrolled device with a pending family invite --
            !enrolled && pendingToken.isNotBlank() -> {
                SectionCard("You've been invited") {
                    Text(
                        "Tap Join to enroll this device and join the family group in one step.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    // Invite links can name any server. Joining one lets whoever runs it see this phone's location and send it commands,
                    // so the address is always shown, and a non-Vigil server needs an explicit "I trust it".
                    OutlinedTextField(
                        pendingUrl, { pendingUrl = it; trustOther = false }, Modifier.fillMaxWidth(),
                        label = { Text("Server") }, singleLine = true,
                        placeholder = { Text("https://your-server.example.com") }
                    )
                    val official = app.vigil.security.core.ServerTrust.isOfficial(pendingUrl)
                    if (!official) {
                        Text("Warning: this invite uses a server that is not ShieldLark's (${app.vigil.security.core.ServerTrust.host(pendingUrl).ifBlank { "unknown" }}). Whoever runs it could " + (if (Edition.FULL) "see where this phone is and send it commands" else "see this phone's name and model and what ShieldLark looks up online") + ". Only join if you know and trust the person who sent the link.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                        Row(modifier = Modifier.toggleRow(trustOther, role = Role.Checkbox) { trustOther = it }, verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = trustOther, onCheckedChange = null, modifier = Modifier.padding(14.dp))
                            Text("I know who runs this server and trust it", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    msg?.let {
                        Text(it, color = if (it.startsWith("Failed") || it.startsWith("Could not")) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
                    }
                    Button({
                        if (pendingUrl.isBlank()) { msg = "Server URL is required"; return@Button }
                        if (!pendingUrl.trim().startsWith("https://")) { msg = "Could not join: the server must use https://"; return@Button }
                        if (!app.vigil.security.core.ServerTrust.isOfficial(pendingUrl) && !trustOther) { msg = "Could not join: confirm you trust this server first"; return@Button }
                        // Joining can bring another license, for a plan without parental controls.
                        lock.run("join another family") { busy = true; msg = null; scope.launch {
                            try {
                                val r = withContext(Dispatchers.IO) {
                                    EnterpriseClient.joinFamilyAndEnroll(ctx, pendingToken.trim(), pendingUrl.trim())
                                }
                                busy = false
                                r.fold(
                                    { name -> msg = "Joined “$name”"; pendingToken = ""; reload() },
                                    { msg = "Failed: ${it.message}" }
                                )
                            } catch (e: Exception) {
                                busy = false
                                msg = "Failed: ${e.message}"
                            }
                        } }
                    }, enabled = !busy) { Text(if (busy) "Joining…" else "Join family") }
                }
            }

            // -- Unenrolled, no plan, no invite -- show paywall --
            !enrolled && !hasFamilyPlan -> Paywall(Licensing.Feature.FAMILY_LOCATION, embedded = true)

            // -- Unenrolled, has plan, but no invite --
            !enrolled -> {
                SectionCard {
                    Text(
                        if (Edition.FULL) "Ask your family admin to send you an invite link, or enroll with your organization first in Settings → Organization." else "Ask your family admin to send you an invite link.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }

            // -- Enrolled: full family management --
            else -> {
                if (waiting && families.isEmpty()) SectionCard("Waiting for your family") { ReturnPending() }
                // Location sharing
                if (Edition.FULL) SectionCard("Share my location") {
                    Text(
                        "Only takes effect if you are a member of a family group with sharing on — this toggle is your consent.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    ToggleRow("Share my location with my family", sharing) { on ->
                        locationStatus = null
                        if (on) {
                            // Foreground location is required; notifications (Android 13+) make the "sharing is on" notice visible.
                            val perms = mutableListOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
                            if (Build.VERSION.SDK_INT >= 33) perms += Manifest.permission.POST_NOTIFICATIONS
                            permLauncher.launch(perms.toTypedArray())
                        } else {
                            FamilyLocationService.stop(ctx)   // also tells the server ([FamilySharing])
                            Prefs.familyLocationSharing = false
                            EnterpriseClient.scheduleFamilyLocation(ctx) // cancels the periodic report
                        }
                    }
                    if (late) Text("Your family gets this change when ShieldLark's server can be reached.", modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall)
                    Text(syncStatus, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    svcError?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
                    OutlinedButton({
                        // MainActivity is singleTask: this delivers the route to the running instance.
                        runCatching { ctx.startActivity(Intent(ctx, MainActivity::class.java).putExtra("route", "family_location").addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)) }
                    }) { Text("Open live map & safe zones") }

                    OutlinedButton({
                        // FIX: Check permission before attempting to report location.
                        if (!hasLocationPermission) {
                            locationStatus = "Location permission not granted. Enable it first."
                            permLauncher.launch(
                                arrayOf(
                                    Manifest.permission.ACCESS_FINE_LOCATION,
                                    Manifest.permission.ACCESS_COARSE_LOCATION
                                )
                            )
                            return@OutlinedButton
                        }
                        locationBusy = true; locationStatus = null
                        scope.launch {
                            try {
                                val r = EnterpriseClient.reportLocation(ctx, "manual")
                                locationBusy = false
                                locationStatus = r.fold({ "Sent to the console at ${java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date())}" }, { "Failed: ${it.message}" })
                            } catch (e: Exception) {
                                locationBusy = false
                                locationStatus = "Failed: ${e.message}"
                            }
                        }
                    }, enabled = !locationBusy && sharing) { Text(if (locationBusy) "Sending…" else "Share now") }
                    locationStatus?.let {
                        Text(
                            it,
                            color = if (it.startsWith("Failed") || it.startsWith("Location permission"))
                                MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                        )
                    }
                }

                // Geofence alerts for this device
                val transitions = events.filter {
                    it.kind == EventKind.SYSTEM &&
                            (it.title.startsWith("You entered") || it.title.startsWith("You left"))
                }.take(10)
                if (Edition.FULL && transitions.isNotEmpty()) SectionCard("Geofence alerts for this device") {
                    transitions.forEach { EventRow(it) }
                }

                // Family groups
                if (!familiesLoaded) {
                    CircularProgressIndicator(Modifier.align(Alignment.CenterHorizontally))
                } else if (families.isEmpty()) {
                    SectionCard("Create a family group") {
                        Text(
                            "You'll become the admin — invite family members by sharing the generated link.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        OutlinedTextField(
                            createName, { createName = it }, Modifier.fillMaxWidth(),
                            label = { Text("Group name (e.g. Smith Family)") }, singleLine = true
                        )
                        msg?.let {
                            Text(it, color = if (it.startsWith("Failed") || it.startsWith("Could not")) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
                        }
                        Button({
                            busy = true; msg = null
                            scope.launch {
                                try {
                                    val r = withContext(Dispatchers.IO) { EnterpriseClient.createFamily(createName.trim()) }
                                    busy = false
                                    r.fold({ msg = "Family group created!"; createName = ""; reload() }, { msg = "Failed: ${it.message}" })
                                } catch (e: Exception) {
                                    busy = false
                                    msg = "Failed: ${e.message}"
                                }
                            }
                        }, enabled = !busy && createName.isNotBlank()) { Text(if (busy) "Creating…" else "Create") }
                    }
                    SectionCard("Join with invite token") {
                        OutlinedTextField(
                            joinToken, { joinToken = it }, Modifier.fillMaxWidth(),
                            label = { Text("Invite token") }, singleLine = true
                        )
                        Button({
                            busy = true; msg = null
                            scope.launch {
                                try {
                                    val r = withContext(Dispatchers.IO) { EnterpriseClient.joinFamily(joinToken.trim()) }
                                    busy = false
                                    r.fold({ name -> msg = "Joined “$name”"; joinToken = ""; reload() }, { msg = "Failed: ${it.message}" })
                                } catch (e: Exception) {
                                    busy = false
                                    msg = "Failed: ${e.message}"
                                }
                            }
                        }, enabled = !busy && joinToken.isNotBlank()) { Text(if (busy) "Joining…" else "Join") }
                        msg?.let {
                            Text(it, color = if (it.startsWith("Failed") || it.startsWith("Could not")) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
                        }
                    }
                } else {
                    families.forEach { fam ->
                        val famId = fam["id"]?.jsonPrimitive?.longOrNull ?: return@forEach
                        val famName = fam["name"]?.jsonPrimitive?.contentOrNull ?: "Family group"
                        val isAdmin = fam["isOwner"]?.jsonPrimitive?.contentOrNull == "true" ||
                                fam["role"]?.jsonPrimitive?.contentOrNull == "admin"
                        SectionCard(famName) {
                            Text(
                                "Your role: ${fam["role"]?.jsonPrimitive?.contentOrNull ?: "member"}",
                                style = MaterialTheme.typography.bodySmall
                            )

                            // Somebody else may have put this phone in the group while the switch was already on.
                            if (Edition.FULL && sharing && !late && !FamilySharing.shares(fam)) {
                                Text("This family does not see your location yet.", style = MaterialTheme.typography.bodySmall)
                                OutlinedButton({
                                    busy = true
                                    scope.launch {
                                        val r = withContext(Dispatchers.IO) { runCatching { EnterpriseClient.shareLocationWith(famId, true) } }
                                        busy = false
                                        r.onFailure { answered = "Failed: ${it.message}" }
                                        reload()
                                    }
                                }, enabled = !busy) { Text("Share with this family") }
                            }

                            FamilyReturns.of(fam).forEach { who ->
                                ReturnQuestion(who, busy) { yes ->
                                    lock.run("answer for the family") { busy = true; scope.launch {
                                        val r = EnterpriseClient.confirmReturn(famId, who, yes)
                                        busy = false
                                        answered = r.fold({ if (!it) "This was answered already." else if (yes) "${who.name} is back in the family." else "${who.name} stays out of the family. Call them and tell them what happened." }, { "Failed: ${it.message}" })
                                        reload()
                                    } }
                                }
                            }
                            answered?.let { Text(it, modifier = Modifier.announced(), color = if (it.startsWith("Failed")) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary) }

                            // Member list (admin only)
                            val members = membersMap[famId]
                            if (isAdmin && !members.isNullOrEmpty()) {
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    "Members (${members.size})",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                                members.forEach { m ->
                                    val mName = m["name"]?.jsonPrimitive?.contentOrNull ?: "Unknown device"
                                    val mRole = m["role"]?.jsonPrimitive?.contentOrNull ?: "member"
                                    val mLastSeen = m["last_seen"]?.jsonPrimitive?.longOrNull
                                    val lastSeenStr = mLastSeen?.let {
                                        val diff = System.currentTimeMillis() - it
                                        when {
                                            diff < 60_000L -> "just now"
                                            diff < 3_600_000L -> "${diff / 60_000}m ago"
                                            diff < 86_400_000L -> "${diff / 3_600_000}h ago"
                                            else -> "${diff / 86_400_000}d ago"
                                        }
                                    } ?: "never seen"
                                    FlowRow(
                                        Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Text(raw(mName), style = MaterialTheme.typography.bodySmall)
                                        Text(
                                            if (Edition.FULL) "$mRole · $lastSeenStr" + (if (m["edition"]?.jsonPrimitive?.contentOrNull == "play") " · Google Play edition: no location, alerts or reports" else "") else mRole,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    val mDev = m["device_id"]?.jsonPrimitive?.longOrNull
                                    if (mDev != null && mRole != "admin") {
                                        androidx.compose.material3.TextButton(onClick = {
                                            // The phone removed here can be the parent's, which would end its alerts.
                                            lock.run("remove a family phone") { scope.launch {
                                                val r = withContext(Dispatchers.IO) { EnterpriseClient.removeFamilyMember(famId, mDev) }
                                                msg = if (r.isSuccess) "Removed $mName — that seat is free again." else "Could not remove: ${r.exceptionOrNull()?.message}"
                                                if (r.isSuccess) membersMap = membersMap.toMutableMap().also { it[famId] = (it[famId] ?: emptyList()).filter { x -> x["device_id"]?.jsonPrimitive?.longOrNull != mDev } }
                                            } }
                                        }) { Text("Remove $mName", style = MaterialTheme.typography.labelSmall) }
                                    }
                                }
                            }

                            // Invite (admin only)
                            if (isAdmin) {
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    "Invite someone:",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                                OutlinedTextField(
                                    if (inviteForFamilyId == famId) inviteEmail else "",
                                    { inviteEmail = it; inviteForFamilyId = famId },
                                    Modifier.fillMaxWidth(),
                                    label = { Text("Email (optional)") }, singleLine = true,
                                    placeholder = { Text("Leave blank for link only") }
                                )
                                Button({
                                    busy = true; inviteLink = null; inviteForFamilyId = famId
                                    scope.launch {
                                        try {
                                            val r = withContext(Dispatchers.IO) {
                                                EnterpriseClient.inviteToFamily(
                                                    famId,
                                                    inviteEmail.trim().takeIf { it.contains("@") }
                                                )
                                            }
                                            busy = false
                                            r.fold(
                                                { obj -> inviteLink = obj["inviteLink"]?.jsonPrimitive?.contentOrNull },
                                                { msg = "Failed: ${it.message}" }
                                            )
                                        } catch (e: Exception) {
                                            busy = false
                                            msg = "Failed: ${e.message}"
                                        }
                                    }
                                }, enabled = !busy) { Text("Get invite link") }
                                if (inviteForFamilyId == famId && inviteLink != null) {
                                    Text(
                                        raw(inviteLink!!),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    OutlinedButton({ clipboard.setText(AnnotatedString(inviteLink!!)) }) {
                                        Text("Copy link")
                                    }
                                }
                            }
                        }
                    }

                    // Join another family
                    SectionCard("Join another family group") {
                        OutlinedTextField(
                            joinToken, { joinToken = it }, Modifier.fillMaxWidth(),
                            label = { Text("Invite token") }, singleLine = true
                        )
                        Button({
                            busy = true; msg = null
                            scope.launch {
                                try {
                                    val r = withContext(Dispatchers.IO) { EnterpriseClient.joinFamily(joinToken.trim()) }
                                    busy = false
                                    r.fold({ name -> msg = "Joined “$name”"; joinToken = ""; reload() }, { msg = "Failed: ${it.message}" })
                                } catch (e: Exception) {
                                    busy = false
                                    msg = "Failed: ${e.message}"
                                }
                            }
                        }, enabled = !busy && joinToken.isNotBlank()) { Text(if (busy) "Joining…" else "Join") }
                        msg?.let {
                            Text(it, color = if (it.startsWith("Failed") || it.startsWith("Could not")) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            }
        }

        if (!Edition.FULL) SectionCard(app.vigil.security.edition.EditionRules.TITLE) {
            Text("Your family shares a plan here, and can help each other by looking at a screen after a tap on Allow. This edition does not share locations, scam alerts or reports between phones.", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton({ app.vigil.security.ui.EventNav.request.value = "remotehelp" }) { Text("Remote help") }
                androidx.compose.material3.TextButton({ app.vigil.security.ui.EventNav.request.value = app.vigil.security.edition.EditionRules.ROUTE }) { Text("What is not included") }
            }
        }

        SectionCard("Parental controls") {
            Bullet("Screen time limits and app blocking are configured on this device directly — see Settings → App Lock for app-level locking.")
        }
    }
}
