@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Settings as SettingsIcon
import androidx.compose.material.icons.filled.*
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import app.vigil.security.ui.expands
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.navigation.NavHostController
import app.vigil.security.core.EventLog
import app.vigil.security.core.UpdateReview
import app.vigil.security.core.isThreat
import app.vigil.security.core.Prefs
import app.vigil.security.core.SecurityScore
import app.vigil.security.core.Severity
import app.vigil.security.edition.Edition
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.ui.*
import app.vigil.security.ui.theme.Mint
import app.vigil.security.ui.theme.color
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

val RUNTIME_PERMS: List<String> = buildList {
    add(Manifest.permission.READ_PHONE_STATE); add(Manifest.permission.READ_CALL_LOG); add(Manifest.permission.RECEIVE_SMS); if (Edition.FULL) add(Manifest.permission.READ_SMS)
    add(Manifest.permission.READ_CONTACTS); add(Manifest.permission.RECORD_AUDIO)
    // POST_NOTIFICATIONS is a runtime permission only on Android 13+; on older versions it can never be "granted"
    if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.POST_NOTIFICATIONS)
}

fun Context.hasPerm(p: String) = ContextCompat.checkSelfPermission(this, p) == PackageManager.PERMISSION_GRANTED
/** Starts an activity without ever crashing if no handler exists / the OEM removed the settings page. */
fun Context.safeStart(intent: Intent, fallback: Intent? = null): Boolean {
    return try { startActivity(Intent(intent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); true }
    catch (_: Exception) {
        if (fallback == null) false
        else try { startActivity(Intent(fallback).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); true } catch (_: Exception) { false }
    }
}

fun Context.hasScreeningRole() = runCatching { getSystemService(RoleManager::class.java).isRoleHeld(RoleManager.ROLE_CALL_SCREENING) }.getOrDefault(false)

@Composable
fun rememberOnResume(block: () -> Unit) {
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val obs = LifecycleEventObserver { _, e -> if (e == Lifecycle.Event.ON_RESUME) block() }
        owner.lifecycle.addObserver(obs); onDispose { owner.lifecycle.removeObserver(obs) }
    }
}

@Composable
fun OnboardingScreen(done: () -> Unit) {
    val ctx = LocalContext.current
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }
    var showOptions by rememberSaveable { mutableStateOf(false) }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { tick++ }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { tick++ }
    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        app.vigil.security.ui.SecurityPanel {
            app.vigil.security.ui.VigilShield(Modifier.size(104.dp))
            Text("ShieldLark", modifier = Modifier.asHeading(), style = MaterialTheme.typography.displaySmall, fontWeight = FontWeight.Bold)
            Text("Check calls, texts, email and apps for scams, phishing, cloned voices and spyware.", style = MaterialTheme.typography.bodyLarge)
        }
        Text(
            if (!Edition.FULL) "ShieldLark checks on this phone. It goes online for threat lists, license checks and optional services such as caller ID, breach checks, connected email and remote help."
            else "ShieldLark checks on this phone. It goes online for threat lists, updates, license checks, unfamiliar site and sender domain lookups, and optional services.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        LegalLinks(listOf(LegalPage.PRIVACY, LegalPage.TERMS))
        app.vigil.security.i18n.LanguageChips()
        Button(done, Modifier.fillMaxWidth().heightIn(min = 50.dp)) { Text("Continue without permissions") }
        OutlinedButton({ showOptions = !showOptions }, Modifier.fillMaxWidth().expands(showOptions)) {
            Text(if (showOptions) "Hide setup options" else "Choose protections now")
        }
        Text("You can change these choices later in Protect.", style = MaterialTheme.typography.bodySmall)
        if (!showOptions) return@Column
        app.vigil.security.ui.PrivateContent()
        SectionCard("1 · Permissions") {
            Text(if (Edition.FULL) "Allow call and text screening, contact recognition, microphone access for voice checks and notifications for alerts. Skip any permission you don’t need."
                else "Notifications let ShieldLark send you alerts.", style = MaterialTheme.typography.bodySmall)
            // Google Play asks apps to say what is read, what for and where it goes before Android's own question appears.
            if (!Edition.FULL) {
                Bullet("Call log and phone state: to tell you when a number has called before and to warn you about scam calls. Read on this phone. If you turn on online caller ID, the number of an unknown caller is looked up on ShieldLark's server.")
                Bullet("Incoming texts: to warn you about scam messages. Read on this phone.")
                Bullet("Contacts: only to know which numbers you saved. They stay on this phone.")
                Bullet("Microphone: only while you run a voice check. Nothing is recorded in the background.")
                Bullet("You can say no to any of these. The checks that need it stay off.")
            }
            val missing = RUNTIME_PERMS.filter { !ctx.hasPerm(it) }
            key(tick) {
                Button(
                    onClick = { try { permLauncher.launch(missing.toTypedArray()) } catch (_: Exception) { ctx.safeStart(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${ctx.packageName}"))) } },
                    enabled = missing.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) { Text(if (missing.isEmpty()) "Granted ✓" else "Grant ${missing.size} permissions") }
            }
        }
        SectionCard("2 · Call screening") {
            Text("Lets ShieldLark see incoming calls before they ring and block scam patterns.", style = MaterialTheme.typography.bodySmall)
            key(tick) {
                Button(
                    onClick = {
                        val roleIntent = runCatching { ctx.getSystemService(RoleManager::class.java).createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING) }.getOrNull()
                        if (roleIntent != null) { try { roleLauncher.launch(roleIntent) } catch (_: Exception) { ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)) } }
                        else ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
                    },
                    enabled = !ctx.hasScreeningRole(),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) { Text(if (ctx.hasScreeningRole()) "Enabled ✓" else "Set as call screening app") }
            }
        }
        SectionCard("3 · Message & email screening") {
            Text("Notification access lets ShieldLark read incoming chat/email notifications locally and flag scams in WhatsApp, Telegram, Gmail, Outlook and more.", style = MaterialTheme.typography.bodySmall)
            key(tick) {
                Button(
                    onClick = { ctx.safeStart(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) },
                    enabled = !OverlayGuard.isNotificationListenerEnabled(ctx),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) { Text(if (OverlayGuard.isNotificationListenerEnabled(ctx)) "Enabled ✓" else "Allow notification access") }
            }
        }
        SectionCard("4 · Screen protection") {
            Text("The accessibility service detects windows drawn over your banking apps and scans links visible in mail apps. What it reads is checked on this phone. ShieldLark explains the details before you turn it on.", style = MaterialTheme.typography.bodySmall)
            key(tick) {
                Button(
                    onClick = { app.vigil.security.core.A11y.open(ctx) },
                    enabled = !OverlayGuard.isAccessibilityEnabled(ctx),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) { Text(if (OverlayGuard.isAccessibilityEnabled(ctx)) "Enabled ✓" else "Enable ShieldLark in Accessibility") }
            }
        }
        SectionCard("5 · Your phone number (optional)") {
            var n by remember { mutableStateOf(Prefs.ownNumber) }
            Text("Helps detect callers who fake a number similar to yours.", style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(n, { n = it; Prefs.ownNumber = it }, label = { Text("+1 555 123 4567") }, singleLine = true, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp))
        }
        Spacer(Modifier.height(8.dp))
        Button(
            onClick = done,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 56.dp),
            shape = RoundedCornerShape(16.dp),
        ) { Text("Finish setup", fontWeight = FontWeight.SemiBold) }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
internal fun currentActivity():List<app.vigil.security.core.SecurityEvent> {
    val savedEvents by EventLog.events.collectAsState()
    val events = savedEvents.filter { app.vigil.security.core.NewMessages.visible(it) }
    val saved by UpdateReview.report.collectAsState()
    return remember(events,saved) { UpdateReview.current(events,saved) }
}

private enum class LogView(val label:String) {
    CURRENT("Current warnings"), REVIEW("Needs review"), HISTORY("All history"),
    CHANGED("Changed ratings"), SKIPPED("Couldn’t recheck")
}

@Composable
fun LogScreen(changes: Boolean = false) {
    val phoneReview by app.vigil.security.ai.PhoneDetection.review.collectAsState()
    LaunchedEffect(Unit) { app.vigil.security.ai.PhoneDetection.whileVisible() }
    val savedEvents by EventLog.events.collectAsState()
    val events = savedEvents.filter { app.vigil.security.core.NewMessages.visible(it) }
    val scope = rememberCoroutineScope()
    var filter by remember { mutableStateOf<Severity?>(null) }
    val ctx = LocalContext.current
    val report by UpdateReview.report.collectAsState()
    val status by UpdateReview.status.collectAsState()
    val rows = remember(savedEvents, report) { report?.visible(savedEvents).orEmpty() }
    val full = app.vigil.security.edition.Edition.FULL
    var reviewDetails by remember { mutableStateOf(false) }
    var view by remember { mutableStateOf(if (full && changes) LogView.CHANGED else if (full) LogView.CURRENT else LogView.HISTORY) }
    val current=remember(events,report) { UpdateReview.current(events,report).filter { it.isThreat && it.severity>=Severity.MEDIUM } }
    val uncertain = remember(savedEvents, report) { savedEvents.filter { report?.unverified(it) == true } }
    val changed = remember(savedEvents, report) { savedEvents.mapNotNull { report?.changed(it) }
        .sortedByDescending { it.severity } }
    Column(Modifier.fillMaxSize().padding(20.dp)) {
        Text("Activity Log", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(4.dp))
        Text(
            "Encrypted on-device. ${savedEvents.size} records.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        FlowRow(Modifier.padding(vertical = 10.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            FilterChip(filter == null, { filter = null }, { Text("All") })
            Severity.entries.drop(2).forEach { s ->
                FilterChip(filter == s, { filter = s }, { Text(s.name.lowercase().replaceFirstChar { it.uppercase() }) })
            }
        }
        fun changedRating(id:Long) = rows[id]?.change in setOf(UpdateReview.Change.STRONGER,UpdateReview.Change.WEAKER)
        val list = when(view) {
            LogView.CURRENT -> current
            LogView.REVIEW -> uncertain
            LogView.HISTORY -> if (full) savedEvents else events
            LogView.CHANGED -> changed
            LogView.SKIPPED -> savedEvents.filter { rows[it.id]?.skipped!=null }
        }.filter { filter==null || it.severity>=filter!! }

        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (filter == null && view == (if (full) LogView.CURRENT else LogView.HISTORY)) item {
                SectionCard("ShieldLark AI · On-device review") {
                    val analysis = phoneReview
                    if (analysis == null || !analysis.ids.all { id -> events.any { it.id == id } }) {
                        Text("Waiting for the local review.")
                    } else {
                        Text("Records in 24 hours · ${analysis.count}    Warnings in 10 min · ${analysis.warnings}",
                            style = MaterialTheme.typography.bodyMedium)
                        analysis.reason?.let {
                            Text(it, fontWeight = FontWeight.SemiBold)
                            Text("Timing alone cannot confirm a connection.", style = MaterialTheme.typography.bodySmall)
                        }
                        analysis.guidance?.let { Text(it) }
                        Text("Only activity recorded by enabled protections is available.", style = MaterialTheme.typography.bodySmall)
                    }
                    TextButton({ app.vigil.security.ui.EventNav.request.value = "protect" }) { Text("Check protection access") }
                }
            }
            if (full) item {
                SectionCard {
                    if (status.isNotEmpty()) Text(status)
                    FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                        LogView.entries.forEach { tab ->
                            val count=when(tab) {
                                LogView.CURRENT -> " (${current.size})"
                                LogView.REVIEW -> " (${uncertain.size})"
                                LogView.CHANGED -> " (${changed.size})"
                                else -> ""
                            }
                            FilterChip(view==tab,{ view=tab; filter=null },{ Text(tab.label+count) })
                        }
                        TextButton({ reviewDetails = !reviewDetails }) {
                            Text(if (reviewDetails) "Hide review details" else "Review details")
                        }
                    }
                    if (reviewDetails) {
                        Text("Update review · ${app.vigil.security.BuildConfig.VERSION_NAME}",fontWeight=FontWeight.Bold)
                        if (report!=null) Text(UpdateReview.summary(rows.values))
                        Text("After an update, ShieldLark rechecks saved evidence and matching recent texts on this phone. Missing content cannot be checked.", style = MaterialTheme.typography.bodySmall)
                        Text("Needs review shows older warnings ShieldLark couldn’t verify. All history keeps the original ratings. A lower rating does not prove safety.",style=MaterialTheme.typography.bodySmall)
                        TextButton({
                            UpdateReview.schedule(ctx,System.currentTimeMillis())
                            view=LogView.CURRENT
                            filter=null
                        },enabled=!status.startsWith("Reviewing")) { Text("Reset and recheck") }
                    }
                }
            }
            if (list.isEmpty()) item { Text(when {
                filter!=null -> "No records at this severity."
                view==LogView.CURRENT -> "No current warnings in the saved log."
                else -> "No records in this view."
            }) }
            items(list.size, key = { list[it].id }) { i ->
                val e = list[i]
                SectionCard {
                    EventRow(e, onDismiss = { scope.launch(Dispatchers.IO) { EventLog.dismiss(e.id) } })
                    if (full) rows[e.id]?.let { row ->
                        row.research?.let { DomainReviewNote(it) }
                        Text(row.label,style=MaterialTheme.typography.bodySmall,
                            color=if (changedRating(e.id)) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}

@Composable
internal fun DomainReviewNote(finding: app.vigil.security.core.DomainFinding) {
    val stamp = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT)
        .format(java.util.Date(finding.at))
    val labels = buildList {
        add(finding.domain)
        finding.days?.let { add("$it " + app.vigil.security.i18n.tr("days registered")) }
        if (finding.listed == false) add(app.vigil.security.i18n.tr("No phishing list match"))
        if (finding.community > 0) add(app.vigil.security.i18n.tr("Reports") + " " + finding.community)
    }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(app.vigil.security.i18n.raw(app.vigil.security.i18n.tr("Domain review") + " · " + stamp),
            style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
        Text(finding.reason, style = MaterialTheme.typography.bodyMedium)
        Text(app.vigil.security.i18n.raw(labels.joinToString(" · ")), style = MaterialTheme.typography.bodySmall)
    }
}
