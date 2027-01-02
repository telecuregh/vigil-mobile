package app.vigil.security.ui.screens

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.edition.VpnDisclosure
import app.vigil.security.edition.rememberVpnDisclosure
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.identity.*
import app.vigil.security.license.Licensing
import app.vigil.security.parental.rememberParentalLock
import app.vigil.security.ui.EventNav
import app.vigil.security.vpnguard.*
import kotlinx.coroutines.*

@Composable
private fun PrivacyToggle(title: String, detail: String, selected: Boolean, enabled: Boolean = true, change: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().heightIn(min=58.dp).toggleable(value = selected, enabled = enabled, role = Role.Switch, onValueChange = change),
        verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end=12.dp)) {
            Text(title,style=MaterialTheme.typography.titleSmall)
            Text(detail,style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked=selected,onCheckedChange=null,enabled=enabled)
    }
}

private fun otherVpn(ctx: Context): Boolean = runCatching {
    val cm = ctx.getSystemService(ConnectivityManager::class.java)
    cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
}.getOrDefault(true)

@Composable
private fun NetworkAdSwitch() {
    val ctx = LocalContext.current
    val guard by LocalVpnService.status.collectAsState()
    val vpn by VigilVpnService.connectionState.collectAsState()
    val disclosure = rememberVpnDisclosure()
    val lock = rememberParentalLock()
    var error by remember { mutableStateOf<String?>(null) }
    var configured by remember(guard.state,vpn) { mutableStateOf(DnsBlocker.adBlockingEnabled) }
    var ready by remember { mutableStateOf(DnsBlocker.adListSize > 0) }
    LaunchedEffect(Unit) {
        repeat(12) { if (ready) return@LaunchedEffect; delay(500); ready = DnsBlocker.adListSize > 0 }
    }
    val connected = vpn == VpnState.CONNECTED
    val pending = vpn == VpnState.CONNECTING || vpn == VpnState.RECONNECTING
    val selected = configured && (guard.on || connected || pending)
    val allowed = Licensing.has(Licensing.Feature.VPN_GUARD)
    val detail = when {
        !allowed -> "Network Guard requires a compatible plan"
        !ready -> "Ad and tracker list unavailable"
        !selected -> "Filter known ad and tracker domains across apps"
        pending -> "Waiting for the VPN"
        !connected && !guard.active -> guard.line
        else -> "Filtering known domains · Exceptions still apply"
    }
    fun start() {
        val previous = DnsBlocker.adBlockingEnabled
        if (!Licensing.has(Licensing.Feature.VPN_GUARD) || DnsBlocker.adListSize == 0) return
        if (VigilVpnService.connectionState.value != VpnState.DISCONNECTED || otherVpn(ctx)) {
            error = "Another VPN is active. Review Network Guard first."
            return
        }
        runCatching {
            DnsBlocker.adBlockingEnabled = true
            LocalVpnService.start(ctx)
            configured = true
        }.onFailure { DnsBlocker.adBlockingEnabled = previous; error = "Could not start Network Guard" }
    }
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == android.app.Activity.RESULT_OK) start() else error = "Network Guard was not started"
    }
    PrivacyToggle("Block ad trackers",detail,selected,ready && !pending) { on ->
        error = null
        when {
            !allowed -> EventNav.request.value = "vpn"
            !on -> lock.run("stop blocking ads and trackers") {
                DnsBlocker.adBlockingEnabled = false
                configured = false
            }
            connected || guard.on -> { DnsBlocker.adBlockingEnabled = true; configured = true }
            otherVpn(ctx) -> error = "Another VPN is active. Review Network Guard first."
            else -> disclosure.before(VpnDisclosure.Kind.GUARD) {
                runCatching {
                    val intent = VpnService.prepare(ctx)
                    if (intent == null) start() else consent.launch(intent)
                }.onFailure { error = "Could not start Network Guard" }
            }
        }
    }
    error?.let { Text(it,style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.error) }
    if (error != null || selected && !connected && !guard.active && !pending) {
        TextButton({ EventNav.request.value = "vpn" }) { Text("Open VPN / DNS Guard") }
    }
}

@Composable
internal fun AdPrivacyPanel() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val paused by PrivacyActivity.paused.collectAsState()
    val busy by AdNoticeWatch.busy.collectAsState()
    val reports by AdNoticeWatch.records.collectAsState()
    var enabled by remember { mutableStateOf(AdNoticeWatch.enabled(ctx)) }
    var ask by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf(false) }
    var more by remember { mutableStateOf(false) }
    fun change(on: Boolean) {
        saving = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) { AdNoticeWatch.set(ctx,on) }
                error = false
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { error = true }
            finally { enabled = AdNoticeWatch.enabled(ctx); saving = false }
        }
    }
    val state = when {
        !enabled -> "Check public policies and flag sharing or default ads"
        paused -> "Paused in Privacy activity"
        busy -> "Checking notices"
        reports.isEmpty() -> "Waiting for the first check"
        else -> tr("Checked") + " · " + reports.values.count { !it.unavailable } + "   " +
            tr("Unavailable") + " · " + reports.values.count { it.unavailable }
    }
    if (ask) AlertDialog(onDismissRequest={ ask=false },
        title={ Text("Check app notices automatically?") },
        text={ Text("This can reveal installed apps to Google Play, including background and system apps. ShieldLark checks visible app IDs in batches and visits publishers’ notices. Sites see your IP. Results are encrypted on this phone. Turn this off to clear them.") },
        confirmButton={ TextButton({ ask=false; change(true) }) { Text("Enable checks") } },
        dismissButton={ TextButton({ ask=false }) { Text("Cancel") } })
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal=16.dp,vertical=8.dp),verticalArrangement=Arrangement.spacedBy(6.dp)) {
            NetworkAdSwitch()
            HorizontalDivider()
            PrivacyToggle("Notice alerts",state,enabled,!saving && (!paused || enabled)) {
                if (it) ask=true else change(false)
            }
            if (enabled && !app.vigil.security.core.Notifier.canAlert(ctx))
                TextButton({ runCatching { ctx.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE,ctx.packageName)) }.onFailure { error=true } }) { Text("Enable Android notifications") }
            if (error) Text("Couldn’t complete this change",color=MaterialTheme.colorScheme.error)
            HorizontalDivider()
            TextButton({ more = !more }) { Text(if (more) "Hide ad controls" else "Google & Android ad controls") }
            if (more) {
                Text("Network blocking cannot change account settings. In My Ad Center, turn off Personalized ads for the account you use on YouTube.",style=MaterialTheme.typography.bodySmall)
                OutlinedButton({ runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW,Uri.parse("https://myadcenter.google.com/"))) }.onFailure { error=true } }) { Text("Open My Ad Center") }
                Text("In Android privacy settings, look for Ads → Ads privacy. Options vary by phone.",style=MaterialTheme.typography.bodySmall)
                OutlinedButton({ runCatching { ctx.startActivity(Intent(Settings.ACTION_PRIVACY_SETTINGS)) }.onFailure { error=true } }) { Text("Open Android privacy") }
            }
        }
    }
}

@Composable
internal fun NoticeAction(pkg: String, record: NoticeRecord?, pageLink: String?, open: (String) -> Unit) {
    val provider = AdNotice.provider(pkg)
    val url = provider ?: pageLink ?: record?.takeUnless { it.unavailable }?.choice
    if (record != null && record.passage.isNotBlank()) {
        if (record.unavailable) Text("Previous finding · refresh unavailable",style=MaterialTheme.typography.labelMedium)
        Text(record.risk.title,fontWeight=FontWeight.SemiBold)
        Text(raw(record.passage),style=MaterialTheme.typography.bodySmall)
        TextButton({ open(record.source) }) { Text("Open source notice") }
    }
    if (url != null) {
        Text(when {
            pkg == AppNotice.TLIFE -> "T-Mobile says to sign in and set Do Not Sell or Share to OFF (gray)."
            AdSignals.googleAccount(pkg) -> "Turn off Personalized ads in the Google account this app uses."
            else -> "Check the provider’s setting. You may need to sign in."
        },style=MaterialTheme.typography.bodySmall)
        OutlinedButton({ open(url) }) {
            Text(when {
                AdSignals.googleAccount(pkg) -> "Open My Ad Center"
                pkg == AppNotice.TLIFE -> "Open T-Mobile Privacy Dashboard"
                else -> "Open privacy choices"
            })
        }
    }
}
