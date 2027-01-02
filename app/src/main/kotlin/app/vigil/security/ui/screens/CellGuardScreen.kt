@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import app.vigil.security.i18n.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.ai.live.LiveAiCard
import app.vigil.security.ai.live.LiveFacts
import app.vigil.security.ai.live.LiveKind
import app.vigil.security.ai.live.SignalTrend
import app.vigil.security.core.Prefs
import app.vigil.security.license.Licensing
import app.vigil.security.radar.CellGuard
import app.vigil.security.radar.CellGuardService
import app.vigil.security.radar.CgLevel
import app.vigil.security.ui.EventNav
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.Bullet
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.theme.readable
import androidx.compose.runtime.ReadOnlyComposable
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

private val ALERT_RED: Color @Composable @ReadOnlyComposable get() = Color(0xFFC62828).readable()
private val WARN_AMBER: Color @Composable @ReadOnlyComposable get() = Color(0xFFEF6C00).readable()

/** Cell Guard: fake cell tower and forced-2G alerts (Free), with history, travel report and evidence export (Privacy plan). */
@Composable
fun CellGuardScreen() {
    val ctx = LocalContext.current
    val running by CellGuard.running.collectAsState()
    val live by CellGuard.live.collectAsState()
    val findings by CellGuard.findings.collectAsState()
    var on by remember { mutableStateOf(Prefs.cellGuard) }
    var msg by remember { mutableStateOf<String?>(null) }
    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(Unit) { CellGuard.init(ctx) }
    rememberOnResume { tick++ }

    val bgLocation = remember(tick) { CellGuard.hasBackgroundLocation(ctx) }
    val perms = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        if (CellGuard.hasPermissions(ctx)) { on = CellGuardService.start(ctx); msg = if (on) null else "Cell Guard could not start. This phone may have no cellular radio." }
        else { on = false; Prefs.cellGuard = false; msg = "Cell Guard needs Location and Phone permissions to read your cell connection." }
    }
    fun turnOn() {
        val need = buildList {
            add(Manifest.permission.ACCESS_FINE_LOCATION); add(Manifest.permission.READ_PHONE_STATE)
            if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (CellGuard.hasPermissions(ctx)) { on = CellGuardService.start(ctx); if (!on) msg = "Cell Guard could not start. This phone may have no cellular radio." }
        else perms.launch(need.toTypedArray())
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Cell Guard", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text("Watches your phone's connection to cell towers for fake towers (IMSI catchers) and forced 2G, and alerts you with the evidence. It runs quietly in the status bar.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

        SectionCard {
            Row(modifier = Modifier.toggleRow(on) { v -> if (v) turnOn() else { CellGuardService.stop(ctx); on = false } }, verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Watch my cell connection", fontWeight = FontWeight.SemiBold)
                    Text(if (running) "On" else "Off", style = MaterialTheme.typography.bodySmall, color = if (running) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked = on, onCheckedChange = null)
            }
            msg?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            if (on && !app.vigil.security.edition.Edition.FULL) Text("After the phone restarts, open ShieldLark once to start watching again.", style = MaterialTheme.typography.bodySmall)
            if (app.vigil.security.edition.Edition.FULL && on && !bgLocation) {
                Text("To keep watching with the screen off and after a restart, set ShieldLark's location permission to \"Allow all the time\". Android treats tower IDs as location.",
                    style = MaterialTheme.typography.bodySmall)
                OutlinedButton({
                    runCatching { ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + ctx.packageName)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                }) { Text("Open location permission") }
            }
        }

        live?.let { l ->
            SectionCard("Right now") {
                Text(listOfNotNull(l.gen, l.operator, l.plmn?.let { "($it)" }).joinToString(" "), fontWeight = FontWeight.SemiBold)
                Text(listOfNotNull(l.cid?.let { "Tower $it" }, l.area?.let { "area $it" }, l.dbm?.let { "$it dBm" }, if (l.known) "seen before" else "new to ShieldLark").joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall)
            }
        }

        val recent = findings.filter { it.level != CgLevel.INFO && System.currentTimeMillis() - it.ts < 30 * 86_400_000L }
        SectionCard("Alerts (last 30 days)") {
            if (recent.isEmpty()) Text(if (running) "✓ No signs of a fake tower or forced 2G." else "Turn Cell Guard on to start watching.", style = MaterialTheme.typography.bodyMedium)
            recent.take(20).forEach { f ->
                Text(f.title, fontWeight = FontWeight.SemiBold, color = if (f.level == CgLevel.ALERT) ALERT_RED else WARN_AMBER)
                Text(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(f.ts)), style = MaterialTheme.typography.labelSmall)
                Text(f.proof, style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.width(4.dp))
            }
        }

        val trend = remember { SignalTrend() }
        LiveAiCard(LiveKind.CELL, scene = { LiveFacts.cell(CellGuard.running.value, CellGuard.live.value, CellGuard.findings.value, System.currentTimeMillis(), trend) })

        SectionCard("What Cell Guard checks") {
            Bullet("A test network code (001 or 999) that no real carrier uses, but fake base stations built from lab kits do.")
            Bullet("A lasting drop to 2G outside a call while a usable 4G or 5G signal is there.")
            Bullet("The same tower ID showing up far from where ShieldLark first saw it (towers don't move; a cloned one does).")
            Bullet("A never-seen tower area while you stand still, or an unfamiliar tower far stronger than normal ones.")
            Text("Android doesn't let apps see whether a connection is encrypted or when the network asks for your phone's identity, so Cell Guard never claims to. Tower history stays on this phone, with locations rounded to about 1 km.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        if (Licensing.has(Licensing.Feature.CELL_GUARD_PRO)) CellGuardProSection(ownScreen = false)
        else SectionCard("Cell Guard Pro") {
            Text("Your tower history, a travel report (networks, countries, time on 2G) and an evidence report to share. Part of the Privacy plan.", style = MaterialTheme.typography.bodySmall)
            Button({ EventNav.request.value = "cell_guard_pro" }) { Text("See Cell Guard Pro") }
        }
    }
}

/** History, travel report and evidence export (Privacy plan and above). [ownScreen]: not a part of Cell Guard's screen, which has its own live AI card. */
@Composable
fun CellGuardProSection(ownScreen: Boolean = true) {
    val ctx = LocalContext.current
    val findings by CellGuard.findings.collectAsState()
    var days by remember { mutableIntStateOf(7) }
    val r = remember(findings, days) { CellGuard.report(days) }
    SectionCard("Travel report") {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            listOf(1 to "Today", 7 to "7 days", 30 to "30 days").forEach { (d, label) ->
                if (d == days) Button({ days = d }) { Text(label) } else OutlinedButton({ days = d }) { Text(label) }
            }
        }
        val total = r.genMinutes.values.sum().coerceAtLeast(1)
        Text("Time by network: " + (r.genMinutes.entries.sortedByDescending { it.value }.joinToString { "${it.key} ${it.value * 100 / total}%" }.ifBlank { "nothing recorded yet" }),
            style = MaterialTheme.typography.bodySmall)
        Text("Towers: ${r.towers} · 2G: ${r.twoGEpisodes} time${if (r.twoGEpisodes == 1) "" else "s"}, ${r.twoGMinutes} min", style = MaterialTheme.typography.bodySmall)
        if (r.networks.isNotEmpty()) Text("Networks: ${r.networks.joinToString()}", style = MaterialTheme.typography.bodySmall)
        if (r.countries.isNotEmpty()) Text("Countries: ${r.countries.joinToString()}", style = MaterialTheme.typography.bodySmall)
        Text("Alerts: ${r.alerts} · Warnings: ${r.warnings}", style = MaterialTheme.typography.bodySmall)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Button({
                val text = CellGuard.evidenceText(maxOf(days, 30))
                runCatching { ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_SUBJECT, "Cell Guard report").putExtra(Intent.EXTRA_TEXT, text), tr("Share the report")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            }) { Text("Share evidence report") }
            OutlinedButton({ CellGuard.clearHistory() }) { Text("Clear history") }
        }
    }
    if (ownScreen) {
        LaunchedEffect(Unit) { CellGuard.init(ctx) }
        val trend = remember { SignalTrend() }
        val shown by rememberUpdatedState(r)
        LiveAiCard(LiveKind.CELL, modifier = Modifier.padding(top = 12.dp), scene = { LiveFacts.cell(CellGuard.running.value, CellGuard.live.value, CellGuard.findings.value, System.currentTimeMillis(), trend, shown) })
    }
}
