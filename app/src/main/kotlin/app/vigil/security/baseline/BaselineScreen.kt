@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.baseline

import app.vigil.security.i18n.raw
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import app.vigil.security.i18n.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Severity
import app.vigil.security.privacy.PermissionAuditor
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.SeverityChip
import app.vigil.security.ui.screens.rememberOnResume
import app.vigil.security.ui.theme.color
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.expands
import androidx.compose.ui.semantics.Role

private const val RECENT_SHOWN = 30
private const val ITEMS_SHOWN = 150
private const val MEMBERS_SHOWN = 40

private fun timeText(ts: Long): String = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(ts))

/** How serious, in this screen's own words ("Suspicious" would be wrong for an app the person just installed). */
private fun levelWord(s: Severity): String = when (s) {
    Severity.INFO -> "Routine"
    Severity.LOW -> "Minor"
    Severity.MEDIUM -> "Check this"
    Severity.HIGH -> "High risk"
    Severity.CRITICAL -> "Critical"
}

private fun reasonWords(reason: String): String = when (reason) {
    Trigger.STARTUP -> "when ShieldLark started"
    Trigger.SCHEDULED -> "routine check"
    Trigger.MANUAL -> "you opened this screen"
    Trigger.APP_OPENED -> "when you opened ShieldLark"
    Trigger.CALL_ENDED -> "after a phone call ended"
    Trigger.AFTER_CALL -> "a few minutes after a phone call"
    Trigger.ACCESSIBILITY_CONNECTED -> "when ShieldLark's accessibility service started"
    Trigger.APP_CHANGED -> "after an app was installed, updated or removed"
    Trigger.SETTING_CHANGED -> "after a setting changed"
    Trigger.RELEARN -> "after Re-learn"
    else -> ""
}

/** What became of an entry, for the "Recent changes" list. */
private fun outcomeWords(d: Drift): String = when (d.status) {
    DriftStatus.OPEN -> "Recorded"
    DriftStatus.REJECTED -> "You said this was not you"
    DriftStatus.APPROVED -> when (d.resolution) {
        "relearn" -> "Accepted when you chose Re-learn"
        BaselineEngine.WHY_SYSTEM_UPDATE -> "Learned again quietly"
        else -> "You said this was you"
    }
    DriftStatus.GONE -> when (d.resolution) {
        "removed" -> "Recorded"
        "reverted" -> "Went back to how it was on ${timeText(d.closedAt)}"
        "replaced" -> "Changed again on ${timeText(d.closedAt)}"
        else -> "No longer on this phone since ${timeText(d.closedAt)}"
    }
}

/** The Android settings page where this kind of change is undone, most specific first. */
private fun settingsFor(facet: Facet, pkg: String): Pair<String, List<Intent>> = when (facet) {
    Facet.APPS -> "Open App info" to listOf(PermissionAuditor.appDetails(pkg), Intent(Settings.ACTION_MANAGE_APPLICATIONS_SETTINGS))
    Facet.ACCESSIBILITY -> "Open Accessibility settings" to listOf(PermissionAuditor.accessibilitySettings())
    Facet.DEVICE_ADMIN -> "Open Security settings" to listOf(PermissionAuditor.deviceAdminSettings(), Intent(Settings.ACTION_SETTINGS))
    Facet.NOTIFICATION_LISTENER -> "Open Notification access" to listOf(PermissionAuditor.notificationListenerSettings())
    Facet.DEFAULT_SMS, Facet.DEFAULT_DIALER -> "Open Default apps" to listOf(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS), Intent(Settings.ACTION_SETTINGS))
    Facet.VPN -> "Open VPN settings" to listOf(Intent(Settings.ACTION_VPN_SETTINGS), Intent(Settings.ACTION_WIRELESS_SETTINGS))
    Facet.PRIVATE_DNS -> "Open Network settings" to listOf(Intent(Settings.ACTION_WIRELESS_SETTINGS), Intent(Settings.ACTION_SETTINGS))
    // The certificate list has no public shortcut on every phone, so the Security page is the fallback.
    Facet.CA_CERTS -> "Open certificates" to listOf(Intent("com.android.settings.TRUSTED_CREDENTIALS_USER"), Intent(Settings.ACTION_SECURITY_SETTINGS))
    Facet.INSTALL_SOURCES -> "Open Install unknown apps" to listOfNotNull(
        if (pkg.isEmpty()) null else Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$pkg")),
        Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES))
    Facet.OVERLAY -> "Open Display over other apps" to listOfNotNull(
        if (pkg.isEmpty()) null else PermissionAuditor.overlaySettings(pkg),
        Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION))
    Facet.USB_DEBUG -> "Open Developer options" to listOf(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS), Intent(Settings.ACTION_SETTINGS))
}

/** Tries each page in turn; phones differ in which ones they offer. Returns false when none opened. */
private fun open(ctx: Context, intents: List<Intent>): Boolean {
    for (i in intents) {
        try { ctx.startActivity(Intent(i).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); return true } catch (_: Exception) { }
    }
    return false
}

/**
 * Change Watch: what Vigil learned as normal on this phone, what changed, and what needs a decision. Every number and
 * list on this screen comes from [Baseline.state]; before the first check it says so instead of showing anything.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BaselineScreen(onBack: () -> Unit = {}) {
    val ctx = LocalContext.current
    val ui by Baseline.state.collectAsState()
    val scope = rememberCoroutineScope()
    val views = remember { BaselineEngine(ctx.packageName) }
    val review = remember(ui.data) { views.needsReview(ui.data) }
    val recent = remember(ui.data) { views.recent(ui.data, RECENT_SHOWN) }
    val routine = remember(ui.data) { views.routine(ui.data, RECENT_SHOWN) }
    var showRoutine by rememberSaveable { mutableStateOf(false) }
    val summary = remember(ui.data) { views.summary(ui.data) }
    var tick by remember { mutableIntStateOf(0) }
    val permitted = remember(tick) { Baseline.permitted() }
    var askRelearn by remember { mutableStateOf(false) }
    var askLock by remember { mutableStateOf<Facet?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }

    fun check() {
        if (Baseline.state.value.checking) return
        scope.launch(Dispatchers.IO) { Baseline.checkNow(ctx.applicationContext, Trigger.MANUAL) }
    }
    // Coming back from Android's settings is when this list most needs to be fresh, so every return re-reads the phone.
    rememberOnResume { tick++; check() }

    fun openSettings(facet: Facet, pkg: String) {
        notice = if (open(ctx, settingsFor(facet, pkg).second)) null else "This phone would not open that settings page. Open the Settings app and look there."
    }

    if (askRelearn) AlertDialog(
        onDismissRequest = { askRelearn = false },
        title = { Text("Learn this phone again?") },
        text = {
            Text("ShieldLark will treat everything on this phone right now as normal and start learning again. " +
                "Changes you have not reviewed are accepted. Anything you marked \"Not me\" stays flagged.")
        },
        confirmButton = { TextButton({ askRelearn = false; Baseline.relearn(ctx) }) { Text("Re-learn") } },
        dismissButton = { TextButton({ askRelearn = false }) { Text("Cancel") } },
    )
    askLock?.let { facet ->
        val fs = ui.data.facet(facet)
        val waiting = review.filter { it.facet == facet.key }.flatMap { d -> if (d.group.isNotEmpty()) d.members.map { it.key } else listOf(d.key) }.toSet()
        val kept = fs.items.filter { it.key !in waiting }
        AlertDialog(
            onDismissRequest = { askLock = null },
            title = { Text("Lock ${Texts.facetTitle(facet)}?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("After you lock it, anything added or changed here is flagged as high risk, even if ShieldLark would normally let it pass.")
                    Text(if (kept.isEmpty()) "Allowed: nothing. The list is empty right now." else "Allowed:", fontWeight = FontWeight.SemiBold)
                    kept.take(8).forEach { Bullet(itemLine(it)) }
                    if (kept.size > 8) Text("and ${kept.size - 8} more", style = MaterialTheme.typography.bodySmall)
                    if (waiting.isNotEmpty()) Text("${waiting.size} still waiting for your review ${if (waiting.size == 1) "is" else "are"} left off the list until you decide.",
                        style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = { TextButton({ askLock = null; Baseline.lock(facet) }) { Text("Lock") } },
            dismissButton = { TextButton({ askLock = null }) { Text("Cancel") } },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text(Baseline.TITLE, fontWeight = FontWeight.Bold) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") } },
            )
        },
    ) { pad ->
        LazyColumn(
            Modifier.fillMaxSize().padding(pad),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            item("status") {
                StatusCard(ui, summary, permitted, onCheck = { check() }, onRelearn = { askRelearn = true }, onWatchNow = { Baseline.watchNow() })
            }
            notice?.let { n -> item("notice") { Text(n, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) } }

            item("review-title") { Heading("Needs your review", if (review.isEmpty()) "" else review.size.toString()) }
            if (review.isEmpty()) item("review-empty") {
                Hint(when {
                    !summary.everChecked -> "Nothing yet. ShieldLark lists changes here once it has taken its first look at this phone."
                    else -> "Nothing needs your review. ShieldLark has not found a change that needs a decision."
                })
            }
            items(review, key = { "review-" + it.id }) { d ->
                ReviewCard(d, onApprove = { Baseline.approve(d.id) }, onReject = { Baseline.reject(d.id) }, onOpen = { f, p -> openSettings(f, p) })
            }

            item("recent-title") { Heading("Recent changes", "") }
            if (recent.isEmpty()) item("recent-empty") {
                Hint(when {
                    !summary.everChecked -> "No changes recorded yet."
                    routine.isNotEmpty() -> "Only routine installs, updates and removals so far. Changes you decide on, and smaller ones worth knowing, will be listed here."
                    else -> "No changes recorded yet. Installs, updates, removals and settings that change will be listed here."
                })
            }
            if (recent.isNotEmpty()) item("recent") {
                SectionCard {
                    recent.forEachIndexed { i, d ->
                        if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                        RecentRow(d, onReject = { Baseline.reject(d.id) }, onOpen = { f, p -> openSettings(f, p) })
                    }
                }
            }

            // Store installs and updates arrive every day; they are kept out of the way but never hidden.
            if (routine.isNotEmpty()) item("routine") {
                SectionCard {
                    Row(Modifier.fillMaxWidth().expands(showRoutine).clickable(role = Role.Button) { showRoutine = !showRoutine }, verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Routine installs, updates and removals", fontWeight = FontWeight.SemiBold)
                            Text("${routine.size} most recent. Recorded, nothing to do.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Icon(if (showRoutine) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, contentDescription = if (showRoutine) "Hide" else "Show",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (showRoutine) routine.forEachIndexed { i, d ->
                        if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                        RecentRow(d, onReject = { Baseline.reject(d.id) }, onOpen = { f, p -> openSettings(f, p) })
                    }
                }
            }

            item("normal-title") { Heading("What is normal on this phone", "") }
            items(Facet.entries.toList(), key = { "facet-" + it.key }) { facet ->
                val waiting = remember(review, facet) {
                    review.filter { it.facet == facet.key }.flatMap { d -> if (d.group.isNotEmpty()) d.members.filter { !it.gone }.map { it.key } else listOf(d.key) }.toSet()
                }
                FacetCard(facet, ui.data.facet(facet), waiting,
                    onLock = { askLock = facet }, onUnlock = { Baseline.unlock(facet) }, onOpen = { openSettings(facet, "") })
            }
            item("footer") {
                Text("Everything on this screen is worked out and kept on this phone. Nothing here is sent anywhere.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun Heading(text: String, count: String) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(text, style = MaterialTheme.typography.titleLarge)
        if (count.isNotEmpty()) Text(count, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    }
}

@Composable
private fun Hint(text: String) {
    Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun StatusCard(ui: Baseline.UiState, s: Summary, permitted: Boolean, onCheck: () -> Unit, onRelearn: () -> Unit, onWatchNow: () -> Unit) {
    val hint = MaterialTheme.colorScheme.onSurfaceVariant
    SectionCard {
        val headline = when {
            !permitted -> "Not part of your plan"
            !ui.loaded -> "Opening what ShieldLark has learned"
            !s.everChecked -> if (ui.checking) "Taking the first look at this phone" else "ShieldLark has not looked at this phone yet"
            s.learning -> "Learning what is normal"
            else -> "Watching for changes"
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(headline, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.weight(1f))
            if (ui.checking) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
        }
        when {
            !permitted -> Text("${Baseline.TITLE} is off for this plan. Nothing is being read, recorded or flagged.", color = hint)
            !s.everChecked -> Text("The first look is silent: what is on the phone at that moment becomes the starting point. Changes after that are flagged.", color = hint)
            s.learning -> Text(
                "Settings such as accessibility, device admin and the default texting app are already watched. " +
                    "ShieldLark is still learning your apps until about ${timeText(s.learningEndsAt)}; until then only high-risk app changes are flagged.",
                color = hint)
            else -> Text("ShieldLark knows what is normal here and flags what changes.", color = hint)
        }
        if (permitted && ui.loaded) {
            PhoneCarePanel(ui)

        }
        if (s.everChecked) {
            val why = reasonWords(ui.data.lastReason)
            Text("Last check: ${timeText(ui.data.lastCheckAt)}${if (why.isEmpty()) "" else " ($why)"}", style = MaterialTheme.typography.bodySmall, color = hint)
            Text(
                "Watching ${s.watchedItems} ${if (s.watchedItems == 1) "item" else "items"} in ${s.facetsRead} of ${Facet.entries.size} areas" +
                    (if (s.lockedFacets > 0) " · ${s.lockedFacets} locked" else "") +
                    (if (s.needsReview > 0) " · ${s.needsReview} to review" else ""),
                style = MaterialTheme.typography.bodySmall, color = hint)
            if (s.facetsUnavailable > 0) Text(
                "${s.facetsUnavailable} ${if (s.facetsUnavailable == 1) "area" else "areas"} could not be read on this phone. See the list below for which and why.",
                style = MaterialTheme.typography.bodySmall, color = hint)
        }
        if (ui.storeError) Text(
            "ShieldLark could not open its saved copy of what is normal. What it learns now is kept only until the app restarts. Tap Re-learn to start a fresh copy.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        if (ui.saveError && !ui.storeError) Text(
            "ShieldLark could not save what it learned at the last check (the phone may be out of space). It will try again at the next check.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        if (permitted) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Button(onClick = onCheck, enabled = !ui.checking && ui.loaded) { Text(if (ui.checking) "Checking" else "Check now") }
                OutlinedButton(onClick = onRelearn, enabled = ui.loaded && s.everChecked) { Text("Re-learn") }
            }
            if (s.learning) TextButton(onClick = onWatchNow) { Text("I have looked at the lists below. Flag every change from now on") }
        }
    }
}

@Composable
private fun DetailLines(d: Drift) {
    d.detail.lines().filter { it.isNotBlank() }.forEach { Bullet(it) }
}

@Composable
private fun Members(d: Drift) {
    if (d.members.isEmpty()) return
    var shown by rememberSaveable(d.id) { mutableStateOf(false) }
    TextButton(onClick = { shown = !shown }) { Text(if (shown) "Hide the list" else "Show all ${d.members.size + d.more}") }
    if (!shown) return
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        d.members.take(MEMBERS_SHOWN).forEach { m ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(6.dp).clip(RoundedCornerShape(3.dp)).background(m.severity.color()))
                Spacer(Modifier.width(8.dp))
                Column(Modifier.weight(1f)) {
                    Text(raw(m.label), style = MaterialTheme.typography.bodyMedium, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                    Text(listOf(m.note, if (m.gone && m.change != Change.REMOVED) "no longer on this phone" else "", m.pkg).filter { it.isNotEmpty() }.joinToString(" · "),
                        style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                }
            }
        }
        val rest = d.members.size - MEMBERS_SHOWN + d.more
        if (rest > 0) Text("and $rest more", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun ReviewCard(d: Drift, onApprove: () -> Unit, onReject: () -> Unit, onOpen: (Facet, String) -> Unit) {
    val facet = Facet.of(d.facet)
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SeverityChip(d.severity, levelWord(d.severity))
            Text(timeText(d.firstAt), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(d.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        if (d.status == DriftStatus.REJECTED) Text(
            "You said this was not you. It is still on this phone, so it stays here until it is gone.",
            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
        DetailLines(d)
        Members(d)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (d.status == DriftStatus.OPEN) {
                Button(onClick = onApprove, modifier = Modifier.weight(1f)) { Text("This was me") }
                OutlinedButton(onClick = onReject, modifier = Modifier.weight(1f)) { Text("Not me") }
            } else {
                OutlinedButton(onClick = onApprove, modifier = Modifier.weight(1f)) { Text("This was me after all") }
            }
        }
        if (facet != null) {
            val label = settingsFor(facet, d.pkg).first
            if (facet != Facet.APPS || d.pkg.isNotEmpty()) OutlinedButton(onClick = { onOpen(facet, d.pkg) }, modifier = Modifier.fillMaxWidth()) { Text(label) }
            // For a service or a special access, the app behind it is where it gets uninstalled.
            if (facet != Facet.APPS && d.pkg.isNotEmpty()) TextButton(onClick = { onOpen(Facet.APPS, d.pkg) }) { Text("Open the app's App info to uninstall it") }
        }
    }
}

@Composable
private fun RecentRow(d: Drift, onReject: () -> Unit, onOpen: (Facet, String) -> Unit) {
    var open by rememberSaveable(d.id) { mutableStateOf(false) }
    val facet = Facet.of(d.facet)
    Column {
        Row(Modifier.fillMaxWidth().expands(open).clickable(role = Role.Button) { open = !open }.padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.width(3.dp).height(36.dp).clip(RoundedCornerShape(2.dp)).background(d.severity.color()))
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(d.title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium, maxLines = roomyLines(2), overflow = TextOverflow.Ellipsis)
                Text("${timeText(d.firstAt)} · ${outcomeWords(d)}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Icon(if (open) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, contentDescription = if (open) "Show less" else "Show more",
                tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (open) Column(Modifier.padding(start = 15.dp, bottom = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            SeverityChip(d.severity, levelWord(d.severity))
            DetailLines(d)
            Members(d)
            // A quiet note can still be wrong: someone else may have installed that store app.
            val canFlag = d.status == DriftStatus.OPEN || (d.status == DriftStatus.APPROVED && d.why != BaselineEngine.WHY_SYSTEM_UPDATE)
            if (canFlag) TextButton(onClick = onReject) { Text("This was not me") }
            if (facet != null && d.status != DriftStatus.GONE && d.pkg.isNotEmpty())
                TextButton(onClick = { onOpen(facet, d.pkg) }) { Text(settingsFor(facet, d.pkg).first) }
        }
    }
}

private fun itemLine(item: Item): String {
    val value = item.attr(Attr.VALUE_LABEL).ifEmpty { item.attr(Attr.VALUE) }
    return if (item.attrs.containsKey(Attr.VALUE)) "${item.label}: ${value.ifEmpty { "not set" }}" else item.label
}

@Composable
private fun FacetCard(facet: Facet, fs: FacetState, waiting: Set<String>, onLock: () -> Unit, onUnlock: () -> Unit, onOpen: () -> Unit) {
    val hint = MaterialTheme.colorScheme.onSurfaceVariant
    var open by rememberSaveable(facet.key) { mutableStateOf(false) }
    val read = fs.firstAt != 0L
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Column(Modifier.weight(1f)) {
                Text(Texts.facetTitle(facet), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(Texts.facetAbout(facet), style = MaterialTheme.typography.bodySmall, color = hint)
            }
            if (fs.locked) Icon(Icons.Outlined.Lock, contentDescription = "Locked", tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
        }
        when {
            !read && !fs.available -> {
                Text("Not available on this phone", fontWeight = FontWeight.SemiBold)
                if (fs.unavailableReason.isNotEmpty()) Text(fs.unavailableReason, style = MaterialTheme.typography.bodySmall, color = hint)
            }
            !read -> Text("Not checked yet.", color = hint)
            else -> {
                val single = fs.items.filter { it.attrs.containsKey(Attr.VALUE) }
                val listed = fs.items.filter { !it.attrs.containsKey(Attr.VALUE) }
                single.forEach { item ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(itemLine(item), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                        if (item.key in waiting) Text("needs review", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                    }
                }
                // Single-setting areas (default apps, private DNS, debugging) have no list to count.
                val isList = facet !in setOf(Facet.DEFAULT_SMS, Facet.DEFAULT_DIALER, Facet.PRIVATE_DNS, Facet.USB_DEBUG)
                if (isList) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            if (listed.isEmpty()) "None" else Texts.countNoun(facet, listed.size) + (if (waiting.any { k -> listed.any { it.key == k } }) " · some need review" else ""),
                            Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                        if (listed.isNotEmpty()) TextButton(onClick = { open = !open }) { Text(if (open) "Hide" else "Show") }
                    }
                    if (open) {
                        // Apps a person added are listed before the ones that came with the phone.
                        val ordered = listed.sortedWith(compareBy<Item> { it.isSystem }.thenBy { it.label.lowercase() })
                        ordered.take(ITEMS_SHOWN).forEach { item ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) {
                                    Text(raw(item.label), style = MaterialTheme.typography.bodyMedium, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                                    val second = listOf(item.attr(Attr.SUBTITLE), if (item.isSystem) "came with the phone" else "", item.pkg).filter { it.isNotEmpty() }.joinToString(" · ")
                                    if (second.isNotEmpty()) Text(second, style = MaterialTheme.typography.labelSmall, color = hint, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                                }
                                if (item.key in waiting) Text("needs review", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                            }
                        }
                        if (ordered.size > ITEMS_SHOWN) Text("and ${ordered.size - ITEMS_SHOWN} more", style = MaterialTheme.typography.labelSmall, color = hint)
                    }
                }
                if (fs.note.isNotEmpty()) Text(fs.note, style = MaterialTheme.typography.bodySmall, color = hint)
                if (!fs.available) Text(
                    "Could not be read at the last check, so this shows what ShieldLark knew before. ${fs.unavailableReason}",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                Text(
                    when {
                        fs.status == FacetStatus.LEARNING -> "Still learning (needs a day and ${Policy.LEARN_MIN_OBSERVATIONS} checks; ${fs.observations} so far). Last read ${timeText(fs.lastAt)}."
                        else -> "Watched since ${timeText(fs.establishedAt)}. Last read ${timeText(fs.lastAt)}."
                    },
                    style = MaterialTheme.typography.labelSmall, color = hint)
                if (facet.critical) {
                    Row(modifier = Modifier.toggleRow(fs.locked) { on -> if (on) onLock() else onUnlock() }, verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(if (fs.locked) "Locked" else "Lock this list", fontWeight = FontWeight.Medium)
                            Text(
                                if (fs.locked) "Anything added or changed here is flagged as high risk. Locked ${timeText(fs.lockedAt)}."
                                else "Flag anything added or changed here as high risk from now on.",
                                style = MaterialTheme.typography.bodySmall, color = hint)
                        }
                        Switch(checked = fs.locked, onCheckedChange = null)
                    }
                }
                if (facet != Facet.APPS) TextButton(onClick = onOpen) { Text(settingsFor(facet, "").first) }
            }
        }
    }
}

private enum class CareChoice(val action:String,val explanation:String) {
    LEARN("Learn phone performance","Save battery level, power connection, available memory and free storage on this device during normal Change Watch checks for up to 29 days? Learning never changes settings."),
    CLEAR("Stop and clear performance history","Delete these saved performance readings and stop collecting them? Your security history stays intact."),
    SAVE("Use less memory","Skip advance loading of ShieldLark’s answer model and release it after one idle minute in the foreground. Responses may start more slowly. You can reverse this here."),
    NORMAL("Restore normal loading","Let ShieldLark prepare answers in advance again. The idle model can stay in memory for four minutes."),
    RELEASE("Release idle model","Unload ShieldLark’s answer model from memory if it is idle? The next answer may take longer. No files or conversations will be deleted."),
    DAILY("Learn daily patterns","Save app counts and network totals for up to 29 days to compare daily activity?"),
    FORGET("Stop and clear patterns","Stop recording app counts and data use and clear those daily patterns?")
}

@Composable
private fun PhoneCarePanel(ui:Baseline.UiState) {
    val ctx=LocalContext.current
    val scope=rememberCoroutineScope()
    var choice by remember { mutableStateOf<CareChoice?>(null) }
    var result by remember { mutableStateOf("") }
    var efficient by remember { mutableStateOf(PhoneCare.efficient(ctx)) }
    var working by remember { mutableStateOf(false) }
    var reading by remember { mutableStateOf<CareReading?>(null) }
    var refresh by remember { mutableIntStateOf(0) }
    androidx.compose.runtime.LaunchedEffect(refresh,ui.data.lastCheckAt) {
        reading=kotlinx.coroutines.withContext(Dispatchers.IO) { runCatching { CareReading.read(ctx) }.getOrNull() }
    }
    Text("Phone care",style=MaterialTheme.typography.titleMedium)
    Text(reading?.let { PhoneCare.describe(it,ui) } ?: "No performance reading yet.")
    Text("Compare the same six-hour window on at least seven earlier days. Battery level alone can’t identify which app used it.",style=MaterialTheme.typography.bodySmall)
    fun settings(action:String) {
        if (!open(ctx,listOf(Intent(action)))) result="That settings page isn’t available on this phone."
    }
    FlowRow {
        TextButton({ refresh++ }) { Text("Refresh") }
        TextButton({ settings(android.provider.Settings.ACTION_BATTERY_SAVER_SETTINGS) }) { Text("Battery") }
        TextButton({ settings(android.provider.Settings.ACTION_INTERNAL_STORAGE_SETTINGS) }) { Text("Storage") }
    }
    val learn=if (ui.data.care==null) CareChoice.LEARN else CareChoice.CLEAR
    val mode=if (efficient) CareChoice.NORMAL else CareChoice.SAVE
    for (option in listOf(learn,mode,CareChoice.RELEASE)) {
        androidx.compose.material3.OutlinedButton(onClick={ choice=option },enabled=!working && (option!=learn || !ui.storeError)) {
            Text(option.action)
        }
    }
    if (result.isNotBlank()) Text(result,style=MaterialTheme.typography.bodyMedium)
    val hint=MaterialTheme.colorScheme.onSurfaceVariant
    val profile = ui.data.activity
    Text("Daily patterns", style = MaterialTheme.typography.titleMedium)
    Text("Compare visible app counts and total network use on this phone. Stores counts for up to 29 days. Turning this off clears them.", color = hint)
    profile?.let {
        Text(it.trend(false))
        Text(it.trend(true))
        Text("Data comparisons need four observed hours per day. Unresolved warnings pause learning. Downloads can raise usage.", color = hint)
    }
    val daily=if (ui.data.activity==null) CareChoice.DAILY else CareChoice.FORGET
    androidx.compose.material3.OutlinedButton(onClick={ choice=daily },enabled=!working && !ui.storeError) { Text(daily.action) }
    choice?.let { picked ->
        AlertDialog(onDismissRequest={choice=null},title={ Text(picked.action) },text={ Text(picked.explanation) },
            dismissButton={ TextButton({ choice=null }) { Text("Cancel") } },
            confirmButton={ Button(onClick={
                if (choice!=picked || working) return@Button
                choice=null
                if (!Baseline.permitted()) { result="Change Watch is unavailable."; return@Button }
                working=true
                result=""
                scope.launch {
                    try {
                        when (picked) {
                            CareChoice.LEARN,CareChoice.CLEAR -> Baseline.care(picked==CareChoice.LEARN)
                            CareChoice.DAILY,CareChoice.FORGET -> Baseline.activity(picked==CareChoice.DAILY)
                            CareChoice.RELEASE -> result=kotlinx.coroutines.withContext(Dispatchers.IO) { app.vigil.security.ai.LocalLlm.releaseIdle() }
                            CareChoice.SAVE,CareChoice.NORMAL -> {
                                val on=picked==CareChoice.SAVE
                                val saved=kotlinx.coroutines.withContext(Dispatchers.IO) { PhoneCare.setEfficient(ctx,on) }
                                efficient=PhoneCare.efficient(ctx)
                                result=if (!saved) "Couldn’t save the preference." else if (on) "ShieldLark will load the answer model on demand." else "Normal loading restored."
                            }
                        }
                        refresh++
                    } finally { working=false }
                }
            }) { Text("Confirm") } })
    }
}
