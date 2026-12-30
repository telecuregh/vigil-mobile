package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Prefs
import app.vigil.security.overlay.ScreenRules
import app.vigil.security.overlay.ScreenWatch
import app.vigil.security.overlay.VigilAccessibilityService
import app.vigil.security.ui.spoken
import app.vigil.security.ui.toggleRow

/** What screen watching is doing, what it last checked, and the switch for checking open messages. */
@Composable
fun ScreenWatchCard() {
    val ctx = LocalContext.current
    val connected by VigilAccessibilityService.connected.collectAsState()
    val last by ScreenWatch.last.collectAsState()
    val gate = app.vigil.security.guardian.rememberProtectionGate()
    var extra by remember { mutableStateOf(Prefs.watchOtherApps) }
    var on by remember { mutableStateOf(Prefs.screenMessageScan) }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Check messages as you open them", fontWeight = FontWeight.Medium)
        Text("When a text or chat is on your screen, Vigil checks its wording for scams on your phone. Banking and password apps are never read.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(Modifier.fillMaxWidth().toggleRow(on) { gate.change(app.vigil.security.guardian.GateItem.CHATS, it) { v -> on = v; Prefs.screenMessageScan = v } }.spoken("Check messages as you open them"), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(if (on) "On" else "Off", color = if (on) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
            Switch(checked = on, onCheckedChange = null)
        }
        if (app.vigil.security.edition.Edition.FULL) {
            val licensed = app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.LINK_SCREEN_SCAN)
            HorizontalDivider()
            Text("Watch other apps", fontWeight = FontWeight.Medium)
            Text("Check visible text for scams as you switch apps or scroll. Link checks follow your on-screen link setting. Analysis stays on this phone. Warnings may save an excerpt in the encrypted Activity Log.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("Skips protected apps, passwords and typing fields. Images and video alone cannot be checked here.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (licensed || extra) {
                Row(Modifier.fillMaxWidth().toggleRow(extra) {
                    gate.change(app.vigil.security.guardian.GateItem.OTHER_APPS, it) { v -> extra = v; Prefs.watchOtherApps = v }
                }.spoken("Watch other apps"), horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    Text(when {
                        !extra -> "Off"
                        !licensed -> "Unavailable on this plan"
                        !connected -> "Waiting for screen access"
                        else -> "On while unlocked"
                    }, modifier = Modifier.weight(1f), color = MaterialTheme.colorScheme.primary)
                    Switch(checked = extra, onCheckedChange = null)
                }
            } else Text(ScreenRules.Cant.PLAN.why, style = MaterialTheme.typography.bodySmall)
            if (extra && !androidx.core.app.NotificationManagerCompat.from(ctx).areNotificationsEnabled())
                Text("Allow Vigil notifications to receive warnings while using other apps.", color = MaterialTheme.colorScheme.error)
        }
        if (!connected) {
            Text(ScreenRules.Cant.SERVICE_OFF.why, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            Button({ app.vigil.security.core.A11y.open(ctx) }, Modifier.fillMaxWidth()) { Text("Turn on screen access") }
        }
        val c = last
        if (c == null) Text("Nothing has been checked since Vigil started.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        else {
            val time = java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT, app.vigil.security.i18n.I18n.locale()).format(java.util.Date(c.at))
            Text(raw(tr("Last checked:") + " " + c.app + ", " + time + ". " + c.verdict() + c.reasons.joinToString("") { "\n• " + tr(it) }),
                style = MaterialTheme.typography.bodySmall,
                color = if (c.level == ScreenRules.Level.RISK) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text("Or ask Vigil: \"check this screen\".", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
