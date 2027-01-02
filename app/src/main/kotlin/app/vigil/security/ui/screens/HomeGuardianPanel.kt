package app.vigil.security.ui.screens

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Notifier
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.identity.PrivacyActivity
import app.vigil.security.iot.*
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.asHeading
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private fun homeDate(at: Long) = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(at))

@Composable
internal fun HomeTabs(tab: Int, select: (Int) -> Unit) {
    val status by HomeGuardian.status.collectAsState()
    Row(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Icon(Icons.Outlined.Home, null, tint = MaterialTheme.colorScheme.primary)
        Text("Home Guardian", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
    }
    TabRow(selectedTabIndex = tab) {
        listOf("Overview", "IoT scan", "History").forEachIndexed { index, label ->
            Tab(tab == index, { select(index) }, text = {
                val pending = status.home?.pending ?: 0
                if (index == 2 && pending > 0)
                    BadgedBox(badge = { Badge { Text(pending.toString()) } }) { Text(label) }
                else Text(label)
            })
        }
    }
}

@Composable
private fun Hint(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

private val WifiIssue.message: String get() = when (this) {
    WifiIssue.OFF -> "Turn on Wi-Fi and connect to your home network."
    WifiIssue.DISCONNECTED -> "Connect to your home Wi-Fi and make sure Android is using it."
    WifiIssue.VPN -> "A VPN is the active connection. ShieldLark can’t verify the access point through it."
    WifiIssue.LOCATION_OFF -> "Turn on Location so Android can share your Wi-Fi name."
    WifiIssue.PRECISE -> "In Permissions, allow Location while using ShieldLark and turn on precise location."
    WifiIssue.HIDDEN -> "Android hid the access point details. Reconnect to your Wi-Fi and try again."
    WifiIssue.CHANGED -> "The connection changed. Choose your Wi-Fi again."
    WifiIssue.UNAVAILABLE -> "Wi-Fi details are temporarily unavailable. Try again."
}

@Composable
private fun Setup() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val paused by PrivacyActivity.paused.collectAsState()
    var confirm by remember { mutableStateOf<HomeWifi?>(null) }
    var issue by remember { mutableStateOf<WifiIssue?>(null) }
    var error by remember { mutableStateOf("") }
    var checking by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    fun choose(requestAccess: (() -> Unit)? = null) {
        if (checking || saving || PrivacyActivity.paused.value) return
        checking = true
        issue = null
        error = ""
        scope.launch {
            try {
                val result = HomeRadio.identify(ctx)
                if (PrivacyActivity.paused.value) return@launch
                when (result) {
                    is HomeWifi -> confirm = result
                    is WifiIssue -> if (result == WifiIssue.PRECISE && requestAccess != null) {
                        try { requestAccess() } catch (_: RuntimeException) { issue = WifiIssue.PRECISE }
                    } else issue = result
                }
            } finally { checking = false }
        }
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { choose() }
    fun requestAccess() = permission.launch(arrayOf(Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.ACCESS_FINE_LOCATION))
    val settings = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (issue == WifiIssue.PRECISE) choose() else choose(::requestAccess)
    }
    SectionCard("Watch my home Wi-Fi") {
        Text(if (Build.VERSION.SDK_INT >= 33) "Get notified when a new service keeps appearing on your Wi-Fi."
            else "Save device details from a full scan for firmware reminders.")
        if (paused) Hint("Resume optional checks in Privacy activity to start.")
        else if (issue == null) Hint("Android needs precise location access to show your Wi-Fi name. ShieldLark doesn’t request GPS coordinates here.")
        else Text(requireNotNull(issue).message, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        val action = when (issue) {
            WifiIssue.OFF, WifiIssue.DISCONNECTED, WifiIssue.HIDDEN ->
                "Open Wi-Fi settings" to Intent(Settings.ACTION_WIFI_SETTINGS)
            WifiIssue.LOCATION_OFF -> "Open Location settings" to Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)
            WifiIssue.PRECISE -> "Open app settings" to Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", ctx.packageName, null))
            else -> null
        }
        if (action != null && !paused) {
            Button({
                try { settings.launch(action.second) }
                catch (_: RuntimeException) { error = "Open Android settings, then try again." }
            }, Modifier.fillMaxWidth(), enabled = !checking && !saving) { Text(action.first) }
            TextButton({ choose() }, enabled = !checking && !saving) { Text("Try again") }
        } else {
            Button({ choose(::requestAccess) }, enabled = !paused && !checking && !saving,
                modifier = Modifier.fillMaxWidth()) {
                Text(when {
                    checking -> "Checking Wi-Fi…"
                    saving -> "Saving Wi-Fi…"
                    else -> "Choose current Wi-Fi"
                })
            }
        }
        if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
    }
    confirm?.let { network ->
        AlertDialog(onDismissRequest = { confirm = null }, title = { Text("Save this access point?") },
            text = { Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(raw(network.label), fontWeight = FontWeight.Bold)
                Text("Use only on Wi-Fi you manage. Encrypted history stays on this phone until you forget it.")
                if (Build.VERSION.SDK_INT >= 33) Text("ShieldLark periodically checks advertised services when Android can identify this access point.")
                Text("ShieldLark compares saved models with firmware and login guides on this phone.")
            } },
            confirmButton = { TextButton({
                confirm = null
                saving = true
                scope.launch {
                    try {
                        val ok = withContext(Dispatchers.IO) { HomeGuardian.enable(ctx, network) }
                        if (ok) withContext(Dispatchers.IO) { HomeGuardian.check(ctx, force = true) }
                        else when (val now = HomeRadio.identify(ctx)) {
                            is WifiIssue -> issue = now
                            is HomeWifi -> if (now != network) issue = WifiIssue.CHANGED
                                else error = "Couldn’t save this Wi-Fi. Check your connection and try again."
                        }
                    } finally { saving = false }
                }
            }, enabled = !paused && !saving) { Text("Save and enable") } },
            dismissButton = { TextButton({ confirm = null }) { Text("Cancel") } })
    }
}

@Composable
internal fun ForgetHome() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var confirm by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf(false) }
    TextButton({ confirm = true }) { Text("Forget home and erase history") }
    if (error) Text("Couldn’t erase home history. Try again.", color = MaterialTheme.colorScheme.error)
    if (confirm) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text("Forget this home?") },
        text = { Text("This stops home checks and erases this phone’s saved services, device profiles and home history.") },
        confirmButton = { TextButton({
            confirm = false
            scope.launch { error = !withContext(Dispatchers.IO) { HomeGuardian.forget(ctx) } }
        }) { Text("Forget home") } },
        dismissButton = { TextButton({ confirm = false }) { Text("Cancel") } })
}

@Composable
private fun HomeSummary(home: HomeLedger, status: HomeStatus, history: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val paused by PrivacyActivity.paused.collectAsState()
    var notify by remember { mutableStateOf(Notifier.canNotify(ctx)) }
    rememberOnResume { notify = Notifier.canNotify(ctx) }
    val available = Build.VERSION.SDK_INT >= 33
    SectionCard(if (paused) "Home checks paused" else "Saved Wi-Fi") {
        if (paused) Hint("Resume optional checks in Privacy activity.")
        else if (!available) Hint("Automatic service checks require Android 13 or later. Firmware reminders still work.")
        else if (home.lastLook == 0L) Hint("Waiting for services to appear on this access point.")
        else {
            Text("Last service check", style = MaterialTheme.typography.labelMedium)
            Text(raw(homeDate(home.lastLook)), style = MaterialTheme.typography.titleMedium)
        }
        if (status.message.isNotEmpty() && !paused) Hint(status.message)
        if (home.pending > 0) Button(history, modifier = Modifier.fillMaxWidth()) { Text("Review changes") }
        if (home.lastCatalog > 0) {
            Hint("Device catalog checked")
            Text(raw(homeDate(home.lastCatalog)), style = MaterialTheme.typography.bodySmall)
        }
        if (available || home.devices.any { it.model.isNotBlank() && it.maker.isNotBlank() }) {
            OutlinedButton({ scope.launch(Dispatchers.IO) { HomeGuardian.check(ctx, force = true) } },
                enabled = !paused && !status.busy, modifier = Modifier.fillMaxWidth()) { Text("Check now") }
        }
        if (!notify) TextButton({
            runCatching { ctx.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, ctx.packageName)) }
        }) { Text("Notifications off · Open settings") }
    }
}

@Composable
internal fun DevicePasswordStatus(signal: PasswordSignal, note: PasswordNote? = null, guide: SetupGuide? = null) {
    val ctx = LocalContext.current
    var failed by remember(guide) { mutableStateOf(false) }
    val factory = note?.choice == PasswordChoice.FACTORY
    val listed = guide?.setup == LoginSetup.FACTORY
    when (guide?.setup) {
        LoginSetup.FACTORY -> {
            Text(FACTORY_REVIEW, fontWeight = FontWeight.SemiBold)
            if (note == null) Hint("Current password unverified")
        }
        LoginSetup.CREATE_ADMIN -> Hint("The maker asks you to create an admin login during setup.")
        LoginSetup.OPTIONAL_CAMERA -> Hint("The camera login for third-party apps is created separately.")
        null -> Unit
    }
    when (signal) {
        PasswordSignal.ADVISORY -> {
            Text("Possible factory login risk", fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.error)
            Hint("Check the maker’s updates. A built-in login may need a firmware fix.")
        }
        PasswordSignal.REVIEW -> if (note == null && !listed) {
            Text("Check for a factory password", fontWeight = FontWeight.SemiBold)
            Hint("ShieldLark can’t verify the current password.")
        }
        PasswordSignal.SETUP -> Hint("Possible setup network. If it’s yours, finish setup in the maker’s app.")
        PasswordSignal.UNKNOWN -> if (note == null && guide?.setup != LoginSetup.FACTORY && guide?.setup != LoginSetup.CREATE_ADMIN) Hint("Factory password status unknown")
    }
    if (note != null) {
        Text(if (factory) "You reported a factory password" else "You reported changing the password",
            style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium,
            color = if (factory) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
        Hint("Note added · ${homeDate(note.at)}")
    }
    if (factory || (note == null && (listed || signal.risk != null))) {
        Hint(if (listed) "Follow the guide to replace any factory password with a unique one."
            else "Change any factory password in the maker’s app. Use a unique one.")
    }
    if (guide != null) {
        TextButton({
            failed = runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(guide.url))) }.isFailure
        }) { Text("Manufacturer’s guide") }
        if (failed) Hint("Couldn’t open the guide. Check your browser settings.")
    }
}

@Composable
internal fun SavedHomeDevice(device: HomeDevice, enabled: Boolean, save: suspend (PasswordChoice?) -> Boolean) {
    val scope = rememberCoroutineScope()
    var editing by remember(device) { mutableStateOf(false) }
    var saving by remember(device) { mutableStateOf(false) }
    var failed by remember(device) { mutableStateOf(false) }
    fun choose(choice: PasswordChoice?) {
        if (saving || !enabled) return
        saving = true
        scope.launch {
            try {
                failed = !save(choice)
                if (!failed) editing = false
            } finally { saving = false }
        }
    }
    SectionCard {
        Text(raw(device.name), fontWeight = FontWeight.SemiBold)
        Hint(raw(listOf(device.maker, device.model, device.version).filter { it.isNotBlank() }.joinToString(" · ")))
        Hint("Last seen · ${homeDate(device.seen)}")
        if (device.update.isNotEmpty()) {
            Text("Check for a firmware update", color = MaterialTheme.colorScheme.primary)
            Hint(raw(device.version + " → " + device.update))
            Hint("Confirm the model and version in the maker’s app.")
        }
        if (device.risks.any { it != PasswordSignal.REVIEW.risk && it != PasswordSignal.ADVISORY.risk }) Hint("A previous scan matched a known issue. Scan again for details.")
        DevicePasswordStatus(device.passwordSignal, device.passwordNote, device.guide)
        if (device.ambiguous) Hint("Multiple devices match. Give them different names and scan again.")
        else if (editing && enabled) {
            Hint("Check the device’s admin login in the maker’s app. Only your choice and the date are saved on this phone.")
            if (device.passwordNote?.choice != PasswordChoice.FACTORY)
                OutlinedButton({ choose(PasswordChoice.FACTORY) }, Modifier.fillMaxWidth(), enabled = !saving) { Text("Still using factory password") }
            if (device.passwordNote?.choice != PasswordChoice.CHANGED)
                OutlinedButton({ choose(PasswordChoice.CHANGED) }, Modifier.fillMaxWidth(), enabled = !saving) { Text("I changed the password") }
            if (failed) Text("Couldn’t save. Check the latest scan and try again.", color = MaterialTheme.colorScheme.error)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                if (device.passwordNote != null) TextButton({ choose(null) }, enabled = !saving) { Text("Clear note") }
                TextButton({ editing = false }, enabled = !saving) { Text("Cancel") }
            }
        } else TextButton({ editing = true; failed = false }, enabled = enabled) {
            Text(if (device.passwordNote == null) "Review password" else "Edit password note")
        }
    }
}

@Composable
internal fun HomePanel(scan: () -> Unit, history: () -> Unit) {
    val ctx = LocalContext.current
    val paused by PrivacyActivity.paused.collectAsState()
    val status by HomeGuardian.status.collectAsState()
    val home = status.home
    var more by remember { mutableStateOf(false) }
    var services by remember { mutableStateOf(false) }
    var help by remember { mutableStateOf(false) }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        when {
            !status.loaded -> item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            status.error -> item { SectionCard("History unavailable") {
                Hint("Home checks stopped because ShieldLark couldn’t read or save history. Try reopening ShieldLark before erasing it.")
                TextButton(FeatureSetup.HOME::open) { Text("Home Wi-Fi settings") }
            } }
            home == null -> item {
                OutlinedButton(FeatureSetup.HOME::open, Modifier.fillMaxWidth()) { Text("Set up Home Wi-Fi") }
            }
            else -> item { HomeSummary(home, status, history) }
        }
        item {
            SectionCard("Smart devices") {
                Hint(if (home != null && home.devices.isEmpty()) "Run a full scan on your saved Wi-Fi to add devices that report a model. ShieldLark’s server checks for known issues."
                    else "A full scan checks devices for known issues using ShieldLark’s server.")
                OutlinedButton(scan, modifier = Modifier.fillMaxWidth()) { Text("Open IoT scanner") }
            }
        }
        if (home != null && !status.error) {
            if (home.devices.isNotEmpty()) item { Text("Saved from full scans", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium) }
            val sorted = home.devices.sortedByDescending {
                when {
                    it.passwordNote?.choice == PasswordChoice.FACTORY || it.passwordSignal == PasswordSignal.ADVISORY -> 2
                    it.update.isNotBlank() || it.risks.isNotEmpty() || (it.factoryListed && it.passwordNote == null) -> 1
                    else -> 0
                }
            }
            items(if (more) sorted else sorted.take(3), key = { it.key }) { device ->
                SavedHomeDevice(device, enabled = !paused) { choice ->
                    withContext(Dispatchers.IO) { HomeGuardian.notePassword(ctx, home, device, choice) }
                }
            }
            if (sorted.size > 3) item { TextButton({ more = !more }) { Text(if (more) "Show fewer" else "All saved devices") } }
            if (Build.VERSION.SDK_INT >= 33) {
                item {
                    SectionCard("Advertised services") {
                        Hint("One device can advertise several names. A new name alone doesn’t mean someone broke in.")
                        if (home.signals.isNotEmpty()) TextButton({ services = !services }) { Text(if (services) "Hide services" else "Show services") }
                    }
                }
                if (services) items(home.signals) { s ->
                    Column(Modifier.fillMaxWidth().padding(horizontal = 8.dp)) {
                        Text(raw(s.name), fontWeight = FontWeight.Medium)
                        Hint(raw(HomeLedger.TYPES[s.kind].orEmpty() + " · " + homeDate(s.last)))
                        if (!s.confirmed) Hint("Waiting for a second sighting")
                    }
                }
            }
            item {
                TextButton({ help = !help }) { Text(if (help) "Hide details" else "How checks work") }
                if (help) {
                    Hint("ShieldLark checks when you open the app and periodically when Android allows. It skips Wi-Fi checks if it can’t confirm this access point. A VPN or mesh network can limit visibility.")
                    Hint("ShieldLark compares saved models with manufacturer guides. It never tries passwords. Run a full scan to refresh device details.")
                }
                TextButton(FeatureSetup.HOME::open) { Text("Home Wi-Fi settings") }
            }
        }
    }
}

@Composable
internal fun HomeHistory() {
    val status by HomeGuardian.status.collectAsState()
    val home = status.home
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (home == null || status.error) item { Hint(if (status.error) "History unavailable" else "Save your Wi-Fi to start a private history.") }
        else {
            item {
                Hint("Up to 100 changes on this phone. Marking them read keeps the history.")
                if (home.pending > 0) OutlinedButton({ scope.launch(Dispatchers.IO) { HomeGuardian.reviewed(ctx, home) } }) { Text("Mark all as read") }
            }
            items(home.history.sortedByDescending { it.review }) { event ->
                SectionCard {
                    if (event.review) Text("For review", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelMedium)
                    Text(when (event.kind) {
                        HomeChange.START -> "Saved home Wi-Fi"
                        HomeChange.BASELINE -> "First services recorded"
                        HomeChange.NEW_SERVICE -> "New service seen again"
                        HomeChange.ADDED -> "Device profile saved"
                        HomeChange.VERSION -> "Reported firmware changed"
                        HomeChange.UPDATE -> "Newer firmware listed"
                        HomeChange.RISK -> "Device warning"
                    }, fontWeight = FontWeight.SemiBold)
                    if (event.name.isNotEmpty()) Text(raw(event.name))
                    if (event.kind == HomeChange.RISK) event.detail.split(", ").forEach {
                        Hint(if (it == PasswordSignal.REVIEW.risk) "Check for a factory password" else it)
                    }
                    else if (event.detail.isNotBlank()) Hint(raw(HomeLedger.TYPES[event.detail] ?: event.detail))
                    when (event.kind) {
                        HomeChange.NEW_SERVICE -> Hint("Compare with your router’s device list. A renamed device can also appear here.")
                        HomeChange.UPDATE -> Hint("Check the device’s current version in the maker’s app.")
                        HomeChange.RISK -> if (event.detail.split(", ").any { it == FACTORY_REVIEW || it == PasswordSignal.ADVISORY.risk || it == PasswordSignal.REVIEW.risk })
                            Hint("Review the saved device in Overview. ShieldLark never tests passwords.")
                            else Hint("Run a full scan for the latest details.")
                        else -> Unit
                    }
                    Hint(raw(homeDate(event.at)))
                }
            }
        }
    }
}

@Composable
internal fun HomeWifiSetup() {
    val status by HomeGuardian.status.collectAsState()
    SetupOptions {
        when {
            !status.loaded -> LinearProgressIndicator(Modifier.fillMaxWidth())
            status.error -> { Text("History unavailable"); ForgetHome() }
            status.home == null -> Setup()
            else -> {
                Text("Saved Wi-Fi", style = MaterialTheme.typography.titleMedium)
                ForgetHome()
            }
        }
    }
}
