@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.raw
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.drawable.Drawable
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.core.graphics.drawable.toBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import androidx.compose.material.icons.filled.Timer
import app.vigil.security.core.Prefs
import app.vigil.security.lock.AppLockManager
import app.vigil.security.parental.ScreenTimeManager
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import app.vigil.security.ui.spoken
import app.vigil.security.ui.asHeading

private data class LockableApp(val pkg: String, val label: String, val icon: Drawable?)

/** Task #1: pick which apps require a biometric prompt before opening. Same "launchable, non-system first" app list the privacy dashboard uses. */
@Composable
fun AppLockScreen(nav: NavHostController) {
    val ctx = LocalContext.current
    var apps by remember { mutableStateOf<List<LockableApp>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }
    var locked by remember { mutableStateOf(Prefs.lockedApps) }
    var timeout by remember { mutableIntStateOf(Prefs.appLockTimeoutSec) }
    val lock = app.vigil.security.parental.rememberParentalLock()
    val owner = app.vigil.security.guardian.rememberOwnerCheck()

    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.Default) {
            val pm = ctx.packageManager
            pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
                .map { it.activityInfo.packageName }.distinct()
                .filter { it != ctx.packageName }
                .mapNotNull { pkg -> runCatching {
                    val ai = pm.getApplicationInfo(pkg, 0)
                    LockableApp(pkg, pm.getApplicationLabel(ai).toString(), runCatching { pm.getApplicationIcon(pkg) }.getOrNull())
                }.getOrNull() }
                .sortedBy { it.label.lowercase() }
        }
        loading = false
    }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton({ nav.popBackStack() }) { Icon(Icons.Filled.ArrowBack, "Back") }
            Text("App Lock", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f).asHeading())
        }
        SectionCard {
            Bullet("Locked apps need your fingerprint or face, or your phone's screen lock if you have none set up, even when the phone is unlocked.")
            Bullet("ShieldLark has no way to see what's inside the app; it only gates the Android window from appearing.")
            Text("Re-lock after:", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                listOf(0 to "Every time", 30 to "30s", 120 to "2m", 300 to "5m").forEach { (s, l) ->
                    FilterChip(timeout == s, {
                        fun set() { timeout = s; Prefs.appLockTimeoutSec = s; AppLockManager.forgetAllSessions() }
                        if (app.vigil.security.guardian.GateRules.weakerRelock(timeout, s)) owner.run("Lock apps less often?", "lock apps less often") { set() } else set()
                    }, { Text(l) })
                }
            }
        }
        if (!ScreenTimeManager.hasPermission()) SectionCard("Screen time limits") {
            Text("Needs usage-access permission to measure daily time per app.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton({ ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_USAGE_ACCESS_SETTINGS)) }) { Text("Grant usage access") }
        }
        if (loading) LinearProgressIndicator(Modifier.fillMaxWidth())
        var limitEditing by remember { mutableStateOf<String?>(null) }
        fun loadLimits(): Map<String, Int> = ScreenTimeManager.getConfig().appLimits
        var limits by remember { mutableStateOf(loadLimits()) }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            items(apps, key = { it.pkg }) { a ->
                val isLocked = a.pkg in locked
                val limit = limits[a.pkg]
                Column {
                    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                        if (a.icon != null) Image(a.icon.toBitmap().asImageBitmap(), null, Modifier.size(36.dp)) else Icon(Icons.Filled.Lock, null, Modifier.size(36.dp))
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) { Text(raw(a.label)); if (limit != null) Text("${limit}min/day limit", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                        IconButton({ limitEditing = if (limitEditing == a.pkg) null else a.pkg }) { Icon(Icons.Filled.Timer, "Screen time limit for ${a.label}", tint = if (limit != null) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant) }
                        Switch(isLocked, { on ->
                            fun set() {
                                locked = if (on) locked + a.pkg else locked - a.pkg
                                Prefs.lockedApps = locked
                                AppLockManager.forgetSession(a.pkg)
                                if (!on) app.vigil.security.core.EventLog.add(app.vigil.security.core.EventKind.APPLOCK, app.vigil.security.core.Severity.INFO, "App lock removed: ${a.label}", "The phone's owner confirmed it.")
                            }
                            if (on) set() else owner.run("Stop locking ${a.label}?", "unlock ${a.label}") { set() }
                        }, Modifier.spoken("Lock ${a.label}"))
                    }
                    if (limitEditing == a.pkg) {
                        var text by remember(a.pkg) { mutableStateOf(limit?.toString() ?: "") }
                        Row(Modifier.padding(start = 48.dp, bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(text, { text = it.filter { c -> c.isDigit() } }, Modifier.widthIn(min = 100.dp).weight(1f, fill = false), label = { Text("min/day") }, singleLine = true)
                            TextButton({ lock.run("change a time limit") { text.toIntOrNull()?.let { m -> ScreenTimeManager.setAppLimit(a.pkg, m) }; limits = loadLimits(); limitEditing = null } }) { Text("Save") }
                            if (limit != null) TextButton({ lock.run("remove a time limit") { ScreenTimeManager.setAppLimit(a.pkg, 0); limits = loadLimits(); limitEditing = null } }) { Text("Remove") }
                        }
                    }
                }
            }
        }
    }
}
