@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.ui.SectionCard
import app.vigil.security.i18n.tr
import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.NotificationManagerCompat
import androidx.navigation.NavHostController
import app.vigil.security.BuildConfig
import app.vigil.security.edition.Edition
import app.vigil.security.core.EventLog
import app.vigil.security.core.Prefs
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.license.Licensing
import app.vigil.security.license.Tier
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.ui.go
import app.vigil.security.ui.Portal
import app.vigil.security.ui.theme.Mint
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.asHeading

// ============================================================================
// MoreScreen — Settings & Account
// Every toggle here persists to Prefs, and the component that enforces it (accessibility service,
// notification listener, autofill service, call-screening service) reads the same Prefs value live.
// ============================================================================

private fun isVigilAutofillSelected(ctx: Context): Boolean = try {
    val v = Settings.Secure.getString(ctx.contentResolver, "autofill_service")
    v != null && v.startsWith(ctx.packageName + "/")
} catch (_: Exception) { false }

/** Vigil's own pages on the web, the same ones the stores link to. */
internal enum class LegalPage(val title: String, val path: String) {
    PRIVACY("Privacy policy", "/privacy"), TERMS("Terms", "/terms"), DELETE("How to delete your data", "/delete-account");
    val url: String get() = BuildConfig.WEBSITE_URL + path
}

/** Links to [pages]. Opens the browser; says the address when there is none. */
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
internal fun LegalLinks(pages: List<LegalPage> = LegalPage.entries, modifier: Modifier = Modifier) {
    val ctx = LocalContext.current
    androidx.compose.foundation.layout.FlowRow(modifier) {
        pages.forEach { page ->
            TextButton({ if (!ctx.safeStart(Intent(Intent.ACTION_VIEW, Uri.parse(page.url)))) android.widget.Toast.makeText(ctx, page.url, android.widget.Toast.LENGTH_LONG).show() }) { Text(page.title) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MoreScreen(nav: NavHostController, settings: Boolean = false) {
    val sections = rememberHubSections()
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }
    val license by Licensing.current.collectAsState()
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }

    // ---- Live status (re-read every time the user returns from a system settings page) ----
    val effectiveTier = Licensing.tier
    val tierLabel = effectiveTier.label
    val tierColor = when (effectiveTier) {
        Tier.ENTERPRISE -> Color(0xFF7E57C2).readable()
        Tier.PREMIUM -> Color(0xFF42A5F5).readable()
        Tier.FAMILY -> Color(0xFF66BB6A).readable()
        Tier.PRIVACY -> Color(0xFF26A69A).readable()
        Tier.ESSENTIALS -> Color(0xFF5C6BC0).readable()
        Tier.FREE -> Mint
    }
    val licenseDetail = license?.let { l ->
        when {
            l.expired -> "Expired ${DateFormat.getDateInstance().format(Date(l.expiryMillis))} — tap to renew"
            l.perpetual -> "Perpetual license"
            else -> "Valid until ${DateFormat.getDateInstance().format(Date(l.expiryMillis))}"
        }
    } ?: "Free plan — tap to upgrade or enter a key"
    val accessibilityOn = remember(tick) { runCatching { OverlayGuard.isAccessibilityEnabled(ctx) }.getOrDefault(false) }
    val notifListenerOn = remember(tick) { runCatching { OverlayGuard.isNotificationListenerEnabled(ctx) }.getOrDefault(false) }
    val autofillSelected = remember(tick) { isVigilAutofillSelected(ctx) }
    val screeningRole = remember(tick) { ctx.hasScreeningRole() }
    val notificationsOn = remember(tick) { app.vigil.security.core.Notifier.canAlert(ctx) }
    val vaultExists = remember(tick, app.vigil.security.vault.VaultBackupJob.changed) { runCatching { VaultStore.exists() }.getOrDefault(false) }
    val gate = app.vigil.security.guardian.rememberProtectionGate()
    val lock = app.vigil.security.parental.rememberParentalLock()
    val linkScanLicensed = Licensing.has(Licensing.Feature.LINK_SCREEN_SCAN)

    // ---- Launchers ----
    val appNotificationSettings = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, ctx.packageName)
    val notifPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        tick++
        if (!granted) ctx.safeStart(appNotificationSettings, Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${ctx.packageName}")))
    }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { tick++ }

    var showClearLog by remember { mutableStateOf(false) }
    val owner = app.vigil.security.guardian.rememberOwnerCheck()

    // The same pickers and dialogs as in the vault.
    app.vigil.security.vault.VaultBackupHost()

    if (showClearLog) {
        AlertDialog(
            onDismissRequest = { showClearLog = false },
            title = { Text("Clear activity log?") },
            text = { Text("Clear the activity log? Evidence Center, incident records and separately saved cases are kept. This cannot be undone.") },
            confirmButton = { TextButton(onClick = { showClearLog = false; lock.run("clear the activity log") { scope.launch {
                val ok = kotlinx.coroutines.withContext(Dispatchers.IO) { runCatching { EventLog.clear() }.getOrDefault(false) }
                snackbar.showSnackbar(tr(if (ok) "Activity log cleared." else "Could not clear the activity log. Please retry."))
            } } }) { Text("Clear") } },
            dismissButton = { TextButton(onClick = { showClearLog = false }) { Text("Cancel") } },
        )
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = { HubTopBar(sections, if (settings) "Settings" else "Account and more") { nav.popBackStack() } },
    ) { pad ->
        HubList(
            sections,
            Modifier
                .fillMaxSize()
                .padding(pad),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (!settings && sections.atMenu) {
            // ---- Account Card (opens the license screen) ----
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    onClick = { nav.go("license") },
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.50f),
                    ),
                ) {
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .padding(20.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            Modifier
                                .size(56.dp)
                                .clip(CircleShape)
                                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                Icons.Outlined.Person,
                                contentDescription = null,
                                modifier = Modifier.size(28.dp),
                                tint = MaterialTheme.colorScheme.primary,
                            )
                        }

                        Spacer(Modifier.width(16.dp))

                        Column(Modifier.weight(1f)) {
                            Text(
                                license?.name?.takeIf { it.isNotBlank() } ?: "Account",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = roomyLines(2),
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(Modifier.height(4.dp))
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = tierColor.copy(alpha = 0.15f),
                            ) {
                                Text(
                                    tierLabel,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = tierColor,
                                )
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(
                                licenseDetail,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }

                        Icon(
                            Icons.Filled.ChevronRight,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            // ---- AI Assistant ----
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    onClick = { nav.go("assistant") },
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.60f),
                    ),
                ) {
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            Modifier
                                .size(44.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.12f)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                Icons.Outlined.AutoAwesome,
                                contentDescription = null,
                                modifier = Modifier.size(22.dp),
                                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                        }
                        Spacer(Modifier.width(14.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                "AI Security Assistant",
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = FontWeight.Medium,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                            Text(
                                if (Licensing.has(Licensing.Feature.AI_ASSISTANT)) "Ask about alerts and phone protection" else "Included with ShieldLark ${Licensing.Feature.AI_ASSISTANT.plan.label}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                        }
                        Icon(
                            Icons.Filled.ChevronRight,
                            null,
                            Modifier.size(20.dp),
                            tint = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                    }
                }
            }

            }

            if (settings) {
                if (sections.atMenu && !BuildConfig.PLAY_BUILD) {
                    item {
                        SettingsGroup {
                        SettingsRow(
                            icon = Icons.Outlined.Update,
                            title = "Updates",
                            subtitle = "Installed ${BuildConfig.VERSION_NAME} — check for a newer version",
                            tint = Color(0xFF26A69A).readable(),
                        ) { nav.go("updates") }
                        }
                    }
                }
                hubGroup(sections, "Feature setup", "Email, calls, links, files and safety") {
                    for (area in FeatureSetup.entries) item {
                        Portal(area.title, area.icon) { nav.go(area.route) }
                    }
                }
                hubGroup(sections, "Voice and training", "Train ShieldLark, microphone, conversation and sounds") {
                    item { SectionCard("Train ShieldLark") {
                        Text("Teach ShieldLark your voice and give it examples to learn from.", style = MaterialTheme.typography.bodySmall)
                        Button({ nav.navigate("train") }) { Text("Train ShieldLark") }
                    } }
                    item { VigilSounds() }
                    item { VoiceGreetingSettings() }
                    item { ConversationSettings() }
                    if (app.vigil.security.edition.Edition.FULL) item { BackgroundListeningSettings() }
                    item { app.vigil.security.voice.neural.NeuralVoiceSettings() }
                }
                hubGroup(sections, "Screen and phone control", "Screen watching and assistant access") {
                    item { SectionCard("Screen watching") { ScreenWatchCard() } }
                    if (app.vigil.security.edition.Edition.FULL) item { app.vigil.security.agent.ControlSetupCard() }
                    if (app.vigil.security.edition.Edition.FULL) item { AsksCard() }
                }
                hubGroup(sections, "General", if (notificationsOn) "Appearance, language and notifications" else "Notifications are off · Appearance and language") {
                    item {
                        var expert by remember { mutableStateOf(Prefs.expertMode) }
                        SettingsGroup {
                            AppearanceRow()
                            RowDivider()
                            app.vigil.security.i18n.LanguageRow()
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.Notifications,
                                title = "Notifications",
                                subtitle = if (notificationsOn) "Alerts are on — tap for channels & sounds" else "Alerts are OFF — tap to allow",
                                tint = if (notificationsOn) Color(0xFFFFA726).readable() else Color(0xFFEF5350).readable(),
                            ) {
                                if (Build.VERSION.SDK_INT >= 33 && !ctx.hasPerm(Manifest.permission.POST_NOTIFICATIONS)) {
                                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                } else {
                                    ctx.safeStart(appNotificationSettings, Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${ctx.packageName}")))
                                }
                            }
                            RowDivider()
                            SettingsToggleRow(
                                icon = Icons.Outlined.Code,
                                title = "Expert mode",
                                subtitle = "Show the factors behind your security score",
                                tint = Color(0xFF78909C).readable(),
                                checked = expert,
                                onCheckedChange = { expert = it; Prefs.expertMode = it },
                            )
                        }
                    }
                }
                hubGroup(sections, "Protection", "Scam detection, links, autofill and AI") {
                    item {
                        var overlayGuard by remember { mutableStateOf(Prefs.overlayGuard) }
                        var linkScan by remember { mutableStateOf(Prefs.linkScanOnScreen) }
                        var autofill by remember { mutableStateOf(Prefs.autofillEnabled) }
                        var aiCheck by remember { mutableStateOf(Prefs.aiScamCheck) }
                        var aiServer by remember { mutableStateOf(app.vigil.security.gateway.GuardPrefs.serverBackup(ctx)) }
                        val overlayLocked = EnterpriseClient.locked("overlayGuard")

                        SettingsGroup {
                            SettingsToggleRow(
                                icon = Icons.Outlined.Shield,
                                title = "Overlay Guard",
                                subtitle = when {
                                    overlayLocked -> "Set by your organization"
                                    !Licensing.has(Licensing.Feature.OVERLAY_GUARD) -> "Premium — warns when a fake screen covers a sensitive app"
                                    overlayGuard && !accessibilityOn -> "On, but not protecting yet: Android's Accessibility switch for ShieldLark is off. Tap Protection watch below to fix it."
                                    overlayGuard -> "Active: alerts when a window covers a sensitive app"
                                    else -> "Off"
                                },
                                tint = Color(0xFF26A69A).readable(),
                                checked = overlayGuard,
                                enabled = !overlayLocked,
                                onCheckedChange = {
                                    gate.change(app.vigil.security.guardian.GateItem.OVERLAY, it) { v ->
                                        overlayGuard = v; Prefs.overlayGuard = v
                                        if (v && !accessibilityOn) {
                                            app.vigil.security.core.A11y.open(ctx)
                                            scope.launch { snackbar.showSnackbar(tr("Enable \"ShieldLark\" under Accessibility so Overlay Guard can run")) }
                                        }
                                    }
                                },
                            )
                            RowDivider()
                            if (linkScanLicensed) {
                                SettingsToggleRow(
                                    icon = Icons.Outlined.Link,
                                    title = "On-screen Link Scanning",
                                    subtitle = when {
                                        linkScan && !accessibilityOn -> "On, but the Accessibility service is off — not scanning yet"
                                        linkScan -> "Active in mail & chat apps"
                                        else -> "Off"
                                    },
                                    tint = Color(0xFF29B6F6).readable(),
                                    checked = linkScan,
                                    onCheckedChange = {
                                        gate.change(app.vigil.security.guardian.GateItem.LINKS, it) { v ->
                                            linkScan = v; Prefs.linkScanOnScreen = v
                                            if (v && !accessibilityOn) {
                                                app.vigil.security.core.A11y.open(ctx)
                                                scope.launch { snackbar.showSnackbar(tr("Enable \"ShieldLark\" under Accessibility so link scanning can run")) }
                                            }
                                        }
                                    },
                                )
                            } else {
                                SettingsRow(
                                    icon = Icons.Outlined.Link,
                                    title = "On-screen Link Scanning",
                                    subtitle = "Included with ShieldLark ${Licensing.Feature.LINK_SCREEN_SCAN.plan.label}",
                                    tint = Color(0xFF29B6F6).readable(),
                                ) { nav.go("license") }
                            }
                            RowDivider()
                            SettingsToggleRow(
                                icon = Icons.Outlined.AutoFixHigh,
                                title = "Autofill",
                                subtitle = when {
                                    !Licensing.has(Licensing.Feature.AUTOFILL) -> "Premium — fills vault logins in other apps"
                                    !autofill -> "Off"
                                    !autofillSelected -> "On, but ShieldLark is not your system autofill service yet (see below)"
                                    else -> "Offers vault logins in other apps while the vault is unlocked"
                                },
                                tint = Color(0xFFAB47BC).readable(),
                                checked = autofill,
                                onCheckedChange = { autofill = it; Prefs.autofillEnabled = it },
                            )
                            RowDivider()
                            if (Licensing.has(Licensing.Feature.AI_CHECK)) {
                                val engine = app.vigil.security.ai.AiScamCheck.engineLabel(ctx)
                                val orgServer = app.vigil.security.ai.AiScamCheck.onOrganizationServer()
                                SettingsToggleRow(
                                    icon = Icons.Outlined.AutoAwesome,
                                    title = "AI scam check",
                                    subtitle = when {
                                        !aiCheck -> "Off: only ShieldLark's rules check messages"
                                        engine.isBlank() -> "On, but no AI can read messages yet: turn on the backup below, or install the on-device AI in Ask ShieldLark"
                                        else -> "ShieldLark's AI reads texts, chats and emails the rules didn't flag when they mention money, a link, a number or a request (runs $engine)"
                                    },
                                    tint = Color(0xFF7E57C2).readable(),
                                    checked = aiCheck,
                                    onCheckedChange = { gate.change(app.vigil.security.guardian.GateItem.AI_CHECK, it) { v -> aiCheck = v; Prefs.aiScamCheck = v } },
                                )
                                RowDivider()
                                var readsAll by remember { mutableStateOf(Prefs.aiReadsAll) }
                                SettingsToggleRow(
                                    icon = Icons.Outlined.AutoAwesome,
                                    title = "AI reads every message",
                                    subtitle = "Messages from people who are not in your contacts, even with no risky words. On this phone only, needs Smart or Max. Uses more battery.",
                                    tint = Color(0xFF7E57C2).readable(),
                                    checked = readsAll,
                                    onCheckedChange = { gate.change(app.vigil.security.guardian.GateItem.AI_CHECK, it) { v -> readsAll = v; Prefs.aiReadsAll = v } },
                                    enabled = aiCheck,
                                )
                                RowDivider()
                                if (app.vigil.security.edition.Edition.FULL) {
                                    var readsPages by remember { mutableStateOf(Prefs.aiReadsPages) }
                                    SettingsToggleRow(
                                        icon = Icons.Outlined.AutoAwesome,
                                        title = "AI reads web pages",
                                        subtitle = "Pages that ask for something, on sites ShieldLark doesn't know, in your browser. On this phone only. Banking and password pages are never read.",
                                        tint = Color(0xFF7E57C2).readable(),
                                        checked = readsPages,
                                        onCheckedChange = { gate.change(app.vigil.security.guardian.GateItem.AI_CHECK, it) { v -> readsPages = v; Prefs.aiReadsPages = v } },
                                        enabled = aiCheck,
                                    )
                                    RowDivider()
                                }
                                SettingsToggleRow(
                                    icon = Icons.Outlined.Cloud,
                                    title = if (orgServer) "Backup check on your organization's server" else "Backup check on ShieldLark's own server",
                                    subtitle = "Off unless you turn it on. Used only when this phone's own AI can't read a text, chat or email. " +
                                        (if (orgServer) "This phone is set up with an organization, so the text goes to your organization's server (${app.vigil.security.ai.AiScamCheck.serverHost()}), not to ShieldLark's own. " else "") +
                                        "The words are sent, with the sender's name and the subject of an email. Email addresses, phone numbers, long numbers and link paths are removed first. " +
                                        "Checks containing recognized identity data, codes or instructions aimed at AI stay on this phone. Changing server requires a new opt-in. The server must confirm that only ShieldLark's own AI reads it, and it is not stored.",
                                    tint = Color(0xFF42A5F5).readable(),
                                    checked = aiServer,
                                    onCheckedChange = { aiServer = it; app.vigil.security.gateway.GuardPrefs.setServerBackup(ctx, it) },
                                    enabled = aiCheck,
                                )
                            } else {
                                SettingsRow(
                                    icon = Icons.Outlined.AutoAwesome,
                                    title = "AI scam check",
                                    subtitle = "Every paid plan: ShieldLark's AI reads messages that rules alone can miss. Tap to unlock",
                                    tint = Color(0xFF7E57C2).readable(),
                                ) { nav.go("license") }
                            }
                            RowDivider()
                            var watchesScans by remember { mutableStateOf(Prefs.aiWatchesScans) }
                            SettingsToggleRow(
                                icon = Icons.Outlined.Visibility,
                                title = "AI watches scan screens",
                                subtitle = "While a scan or detection screen is open, ShieldLark's AI says in plain words what it sees. On this phone only, needs Smart or Max. No picture is kept.",
                                tint = Color(0xFF7E57C2).readable(),
                                checked = watchesScans,
                                onCheckedChange = { watchesScans = it; Prefs.aiWatchesScans = it },
                            )
                        }
                    }
                }
                hubGroup(sections, "System Services", "Android permissions and protection status") {
                    item {
                        SettingsGroup {
                            SettingsRow(
                                icon = Icons.Outlined.Shield,
                                title = "Protection watch",
                                subtitle = if (Edition.FULL) "Stopped protections, Bank pause, family notices" else "Stopped protections, Bank pause",
                                tint = Color(0xFF26A69A).readable(),
                            ) { nav.go("guardian") }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.Phone,
                                title = "Call Screening",
                                subtitle = if (screeningRole) "ShieldLark is your call screening app" else "Not set — tap to make ShieldLark the call screening app",
                                tint = if (screeningRole) Color(0xFF66BB6A).readable() else Color(0xFFEF5350).readable(),
                            ) {
                                val roleIntent = runCatching { ctx.getSystemService(RoleManager::class.java).createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING) }.getOrNull()
                                if (roleIntent != null && !screeningRole) {
                                    try { roleLauncher.launch(roleIntent) } catch (_: Exception) { ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)) }
                                } else ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
                            }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.Accessibility,
                                title = "Accessibility Service",
                                subtitle = if (accessibilityOn) "Enabled" else "Disabled — tap to enable",
                                tint = if (accessibilityOn) Color(0xFF66BB6A).readable() else Color(0xFFEF5350).readable(),
                            ) { app.vigil.security.core.A11y.open(ctx) }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.Notifications,
                                title = "Notification Listener",
                                subtitle = if (notifListenerOn) "Enabled" else "Disabled — tap to enable",
                                tint = if (notifListenerOn) Color(0xFF66BB6A).readable() else Color(0xFFEF5350).readable(),
                            ) { ctx.safeStart(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.Key,
                                title = "Autofill Service",
                                subtitle = if (autofillSelected) "ShieldLark is your autofill service" else "Not selected — tap to use the ShieldLark vault for autofill",
                                tint = if (autofillSelected) Color(0xFF66BB6A).readable() else Color(0xFFAB47BC).readable(),
                            ) {
                                ctx.safeStart(
                                    Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${ctx.packageName}")),
                                    Intent(Settings.ACTION_SETTINGS),
                                )
                            }
                        }
                    }
                }
                hubGroup(sections, "My Number", "Caller ID and spoof detection") {
                    item {
                        var ownNumber by remember { mutableStateOf(Prefs.ownNumber) }
                        SettingsGroup {
                            Row(
                                Modifier.fillMaxWidth().padding(16.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Box(
                                    Modifier.size(40.dp).clip(RoundedCornerShape(10.dp)).background(Color(0xFF26C6DA).readable().copy(alpha = 0.12f)),
                                    contentAlignment = Alignment.Center,
                                ) { Icon(Icons.Outlined.Phone, null, Modifier.size(20.dp), tint = Color(0xFF26C6DA).readable()) }
                                Spacer(Modifier.width(14.dp))
                                OutlinedTextField(
                                    ownNumber,
                                    onValueChange = { v -> val clean = v.filter { c -> c.isDigit() || c == '+' || c == ' ' || c == '-' || c == '(' || c == ')' }.take(24); ownNumber = clean; Prefs.ownNumber = clean },
                                    modifier = Modifier.weight(1f),
                                    label = { Text("Your phone number") },
                                    placeholder = { Text("For caller ID spoof detection") },
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                                    singleLine = true,
                                    shape = RoundedCornerShape(12.dp),
                                )
                            }
                        }
                    }
                }
                hubGroup(sections, "Data", "Vault backups, history and deletion") {
                    item {
                        SettingsGroup {
                            SettingsRow(
                                icon = Icons.Outlined.Upload,
                                title = "Export Vault",
                                subtitle = if (vaultExists) "Save an encrypted backup, with or without the attached files" else "No vault created yet",
                                tint = Color(0xFF66BB6A).readable(),
                            ) {
                                if (!VaultStore.exists()) scope.launch { snackbar.showSnackbar(tr("There is no vault to export yet")) }
                                // A copy of the file can be guessed at for as long as somebody likes, so whoever holds the phone proves to be its owner first.
                                else if (!owner.possible && !VaultStore.unlocked.value) scope.launch { snackbar.showSnackbar(tr("Unlock the vault first, then save the backup.")) }
                                else owner.run("Save a vault backup?", "save a vault backup") {
                                    app.vigil.security.vault.VaultBackupJob.begin(ctx)
                                }
                            }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.Download,
                                title = "Import Vault",
                                subtitle = if (vaultExists) "Adds the items your vault does not have. Nothing is replaced or removed." else "Restore from a backup. It needs the backup's master password.",
                                tint = Color(0xFF42A5F5).readable(),
                            ) {
                                if (vaultExists && !VaultStore.unlocked.value) scope.launch { snackbar.showSnackbar(tr("Unlock the vault first, then import the backup.")) }
                                else app.vigil.security.vault.VaultBackupJob.wantImport = true
                            }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.DeleteOutline,
                                title = "Clear Activity Log",
                                subtitle = "Clear the activity log only. Evidence and incidents are kept.",
                                tint = Color(0xFFEF5350).readable(),
                            ) { showClearLog = true }
                            RowDivider()
                            DeleteMyDataRow()
                        }
                    }

                    item {
                        SettingsGroup {
                            SettingsRow(
                                icon = Icons.Outlined.History,
                                title = "Crash reports",
                                subtitle = "Why ShieldLark stopped, to copy or share",
                                tint = Color(0xFF26A69A).readable(),
                            ) { nav.go("crash_reports") }
                        }
                    }
                }
            } else {
                if (sections.atMenu) {
                    item { SectionLabel("Settings & help") }
                    item {
                        SettingsGroup {
                            SettingsRow(
                                icon = Icons.Outlined.Settings,
                                title = "Settings",
                                subtitle = "Notifications, protection switches, system services, data and updates",
                                tint = Color(0xFF78909C).readable(),
                            ) { nav.go("settings") }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.Email,
                                title = "Contact support",
                                subtitle = "Email ShieldLark support",
                                tint = Color(0xFF26A69A).readable(),
                            ) {
                                ctx.safeStart(Intent(Intent.ACTION_SENDTO, Uri.parse("mailto:vigil@getonthejob.com"))
                                    .putExtra(Intent.EXTRA_SUBJECT, "ShieldLark support (v${app.vigil.security.BuildConfig.VERSION_NAME})"))
                            }
                        }
                    }
                }

                hubGroup(sections, "Tools", "Lost phone, calls, family, remote help and privacy") {
                    item {
                        SettingsGroup {
                            SettingsRow(
                                icon = Icons.Outlined.Lock,
                                title = "Lost or stolen phone",
                                subtitle = "Find, lock or erase it with Google's Find Hub",
                                tint = Color(0xFF42A5F5).readable(),
                            ) { app.vigil.security.antitheft.FindHub.open(ctx) }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.History,
                                title = "Event Log",
                                subtitle = "Full security event history",
                                tint = Color(0xFF66BB6A).readable(),
                            ) { nav.go("log") }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.Sms,
                                title = "Calls & Texts Screening",
                                subtitle = "Screening switches and manual checks",
                                tint = Color(0xFF5C6BC0).readable(),
                            ) { nav.go("screening") }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.Phone,
                                title = "Caller ID",
                                subtitle = "Caller names and spam warnings",
                                tint = Color(0xFF26A69A).readable(),
                            ) { nav.go("callerid") }
                            RowDivider()
                            if (Edition.FULL) SettingsRow(
                                icon = Icons.Outlined.Sms,
                                title = "Caregiver mode",
                                subtitle = "Share scam alerts with family, or look after a parent",
                                tint = Color(0xFFEC407A).readable(),
                            ) { nav.go("caregiver") }
                            else SettingsRow(
                                icon = Icons.Outlined.Group,
                                title = "Family",
                                subtitle = "The phones on your Family plan",
                                tint = Color(0xFFEC407A).readable(),
                            ) { nav.go("family") }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.Sms,
                                title = "Driving safety",
                                subtitle = if (Edition.FULL) "Drive reports and crash detection" else "Crash detection that texts your SOS contacts",
                                tint = Color(0xFFFFA726).readable(),
                            ) { nav.go("driving") }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.SupportAgent,
                                title = "Remote help",
                                subtitle = if (Edition.FULL) "Let family help on your phone, or help theirs" else "Let family look at your screen to help, or help them",
                                tint = Color(0xFF42A5F5).readable(),
                            ) { nav.go("remotehelp") }
                            RowDivider()
                            SettingsRow(
                                icon = Icons.Outlined.PrivacyTip,
                                title = "Privacy dashboard",
                                subtitle = "Which apps can see what — with one-tap revoke",
                                tint = Color(0xFF42A5F5).readable(),
                            ) { nav.go("privacy") }
                            RowDivider()
                            if (!Edition.FULL) SettingsRow(
                                icon = Icons.Outlined.Info,
                                title = app.vigil.security.edition.EditionRules.TITLE,
                                subtitle = "What ShieldLark from Google Play leaves out",
                                tint = Color(0xFF7E57C2).readable(),
                            ) { nav.go(app.vigil.security.edition.EditionRules.ROUTE) }
                            else SettingsRow(
                                icon = Icons.Outlined.Business,
                                title = "Organization",
                                subtitle = if (Prefs.orgToken.isNotBlank()) "Enrolled${Prefs.orgName.takeIf { it.isNotBlank() }?.let { " in $it" } ?: ""}" else "Not enrolled — team management and policies",
                                tint = Color(0xFF7E57C2).readable(),
                            ) { nav.go("org") }
                        }
                    }
                }
                hubGroup(sections, "Wear OS watch", "Watch connection and settings") {
                    item { SettingsGroup { WatchRow(onUpgrade = { nav.go("license") }) } }
                }
                hubGroup(sections, "About", "Version, privacy and legal information") {
                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.surface,
                            ),
                        ) {
                            Column(
                                Modifier
                                    .fillMaxWidth()
                                    .padding(20.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Box(
                                    Modifier
                                        .size(56.dp)
                                        .clip(RoundedCornerShape(16.dp))
                                        .background(Mint.copy(alpha = 0.12f)),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Icon(
                                        Icons.Outlined.Shield,
                                        contentDescription = null,
                                        modifier = Modifier.size(32.dp),
                                        tint = Mint,
                                    )
                                }

                                Spacer(Modifier.height(12.dp))

                                Text(
                                    "ShieldLark Security", modifier = Modifier.asHeading(),
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    "v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )

                                Spacer(Modifier.height(8.dp))

                                Text(
                                    if (!Edition.FULL) "Detection runs on this phone. ShieldLark goes online for your license and its threat lists, and for features you use, such as caller ID, breach checks, remote help or email scanning. The backup AI check sends message text only if you turn it on."
                                    else "Detection runs on this phone. ShieldLark goes online for updates, your license and its threat lists, and for features you use, such as caller ID, breach checks, family sharing, email scanning or an organization. The backup AI check sends message text only if you turn it on.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                LegalLinks()
                            }
                        }
                    }
                }
            }

            // Bottom spacer
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(top = 4.dp, start = 4.dp).asHeading(),
    )
}

/** Live reachability differs from installation on a paired watch. */
@Composable
private fun WatchRow(onUpgrade: () -> Unit) {
    val ctx = LocalContext.current
    val premium = Licensing.has(Licensing.Feature.WATCH)
    val bridge = app.vigil.security.watch.WatchBridge
    var refresh by remember { mutableStateOf(0) }
    var status by remember { mutableStateOf(tr("Looking for your watch…")) }
    LaunchedEffect(premium, refresh) {
        if (!premium) return@LaunchedEffect
        bridge.publishSoon(0)
        val known = bridge.watchNames(ctx, false)
        val online = bridge.watchNames(ctx, true)
        status = when {
            known == null || online == null -> tr("Could not check watch connectivity. Tap to retry.")
            known.isEmpty() -> tr("No watch with ShieldLark yet. On your Wear OS watch, install ShieldLark from Google Play.")
            online.isEmpty() -> tr("Watch paired but currently unreachable. Tap to refresh.")
            else -> listOf(online.joinToString(), tr("Reachable. Check warning permissions on your watch."), bridge.sosIssue(ctx).takeIf { it.isNotEmpty() }?.let { tr(it) }).filterNotNull().joinToString(" · ")
        }
    }
    SettingsRow(
        icon = Icons.Outlined.Watch,
        title = "ShieldLark on your watch",
        subtitle = if (premium) status else "Premium — scam call warnings, SOS, ring your phone and a left-behind alert on your Wear OS watch",
        tint = Color(0xFF26A69A).readable(),
    ) { if (premium) refresh++ else onUpgrade() }
}

/** Privacy: erases everything the server holds for this phone (family membership, locations, alerts, drives, votes, push token, license seat). */
@Composable
private fun DeleteMyDataRow() {
    val ctx = LocalContext.current
    var ask by remember { mutableStateOf(false) }; var msg by remember { mutableStateOf("") }
    val lock = app.vigil.security.parental.rememberParentalLock()
    val scope = rememberCoroutineScope()
    SettingsRow(icon = Icons.Outlined.Delete, title = "Delete my data", subtitle = if (msg.isNotBlank()) msg else "Erase what ShieldLark's server holds about this phone", tint = Color(0xFFEF5350).readable()) { lock.run("remove this phone from its family and ShieldLark's server") { ask = true } }
    if (ask) AlertDialog(
        onDismissRequest = { ask = false },
        title = { Text("Delete your data?") },
        text = { Text("This removes this phone from its family group and deletes its shared locations, alerts, drive reports, caller reports, monitored emails, VPN access and install record from ShieldLark's server. A license on this phone registers it again the next time ShieldLark starts; remove the license first to free its seat. Scans and settings on this phone are not touched. It cannot be undone.") },
        confirmButton = { TextButton({ ask = false; scope.launch { val r = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { app.vigil.security.enterprise.EnterpriseClient.deleteMyData(ctx) }; msg = if (r.isSuccess) "Deleted from the server" else "Could not delete: ${r.exceptionOrNull()?.message}" } }) { Text("Delete") } },
        dismissButton = { TextButton({ ask = false }) { Text("Cancel") } },
    )
}

@Composable
private fun RowDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(start = 72.dp),
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.3f),
    )
}

// ---- Appearance: System / Light / Dark ----
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppearanceRow() {
    val current = app.vigil.security.ui.theme.ThemeState.mode.value
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier.size(40.dp).clip(RoundedCornerShape(10.dp)).background(Color(0xFF7E57C2).readable().copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center,
            ) { Icon(Icons.Outlined.Palette, null, modifier = Modifier.size(20.dp), tint = Color(0xFF7E57C2).readable()) }
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text("Appearance", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                Text(
                    if (current == app.vigil.security.ui.theme.ThemeMode.SYSTEM) "Follows your phone's light or dark setting" else "${current.label} theme",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(10.dp))
        FlowRow(Modifier.fillMaxWidth().padding(start = 54.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            app.vigil.security.ui.theme.ThemeMode.entries.forEach { m ->
                FilterChip(
                    selected = current == m,
                    onClick = {
                        Prefs.themeMode = m.key
                        app.vigil.security.ui.theme.ThemeState.mode.value = m
                    },
                    label = { Text(m.label) },
                    leadingIcon = if (current == m) { { Icon(Icons.Filled.Check, null, Modifier.size(16.dp)) } } else null,
                )
            }
        }
    }
}

// ---- Settings Group Container ----
@Composable
private fun SettingsGroup(content: @Composable ColumnScope.() -> Unit) {
    Card(
        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surface,
        ),
    ) {
        Column(
            Modifier.fillMaxWidth(),
            content = content,
        )
    }
}

// ---- Settings Row ----
@Composable
private fun SettingsRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    tint: Color = MaterialTheme.colorScheme.primary,
    onClick: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        onClick = onClick,
        color = Color.Transparent,
    ) {
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(tint.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, null, modifier = Modifier.size(20.dp), tint = tint)
            }

            Spacer(Modifier.width(14.dp))

            Column(Modifier.weight(1f)) {
                Text(
                    title,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    maxLines = roomyLines(2),
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = roomyLines(2),
                    overflow = TextOverflow.Ellipsis,
                )
            }

            Icon(
                Icons.Filled.ChevronRight,
                null,
                Modifier.size(20.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

// ---- Toggle Row (with Switch) ----
@Composable
private fun SettingsToggleRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    tint: Color = MaterialTheme.colorScheme.primary,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    enabled: Boolean = true,
) {
    Row(
        Modifier
            .fillMaxWidth().toggleRow(checked, enabled = enabled, onChange = onCheckedChange)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(tint.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, null, modifier = Modifier.size(20.dp), tint = tint)
        }

        Spacer(Modifier.width(14.dp))

        Column(Modifier.weight(1f)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
                maxLines = roomyLines(2),
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = roomyLines(2),
                overflow = TextOverflow.Ellipsis,
            )
        }

        Spacer(Modifier.width(8.dp))

        Switch(checked = checked, onCheckedChange = null, enabled = enabled)
    }
}
