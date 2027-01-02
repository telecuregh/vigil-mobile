package app.vigil.security.ui.screens

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.traffic.*
import app.vigil.security.vpnguard.*
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

@Composable
internal fun LiveTrafficScreen(back: () -> Unit, open: (String) -> Unit) {
    val owner = LocalLifecycleOwner.current
    LaunchedEffect(owner) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            TrafficWatch.enter()
            try { awaitCancellation() } finally { TrafficWatch.leave() }
        }
    }
    val reading by TrafficWatch.current.collectAsState()
    LiveTrafficContent(reading, back, open)
}

@Composable
internal fun LiveTrafficContent(reading: LiveReading, back: () -> Unit, open: (String) -> Unit) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = back) { Text("Back") }
            Text("Live traffic", Modifier.weight(1f), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            if (tab != 3) TextButton(onClick = { TrafficWatch.reset() }) { Text("Reset") }
        }
        TabRow(selectedTabIndex = tab) {
            listOf("Live", "Alerts", "Domains", "Apps").forEachIndexed { i, name ->
                Tab(selected = tab == i, onClick = { tab = i }, text = { Text(name) })
            }
        }
        if (tab == 0) TrafficFlag(reading) { tab = 1 }
        when (tab) {
            0 -> LiveRates(reading, open)
            1 -> TrafficAlerts(reading) { tab = it }
            2 -> RecentDomains(reading, open)
            else -> AppTotals()
        }
    }
}


@Composable
private fun TrafficFlag(reading: LiveReading, onDetails: () -> Unit) {
    val dns = reading.dnsWarning
    val flag = reading.flag
    val transfer = reading.transfer?.takeIf { it.at > (flag?.at ?: -1L) }
    val heading = dns ?: transfer?.title ?: flag?.title ?: return
    val description = when {
        dns != null -> tr("DNS Guard blocked a risky lookup.")
        transfer != null -> "ShieldLark · " + tr(transfer.outbound!!.label)
        flag != null -> rateDetail(flag)
        else -> return
    }
    val colors = MaterialTheme.colorScheme
    Surface(color = when {
        dns != null -> colors.errorContainer
        transfer != null -> colors.secondaryContainer
        else -> colors.tertiaryContainer
    }, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
            Text(heading, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text(raw(description), style = MaterialTheme.typography.bodySmall)
            Row {
                TextButton(onClick = onDetails) { Text("Why this happened") }
                TextButton(onClick = { TrafficWatch.dismissFlag() }) { Text("Dismiss") }
            }
        }
    }
}

internal fun rateDetail(flag: RateFlag): String {
    val scope = tr(if (flag.own) "ShieldLark" else "Whole phone")
    val current = tr("At least") + " " + byteLabel(flag.minimum) + "/s · " + flag.seconds + " s"
    val previous = flag.previous?.let { " · " + tr("Previously") + " " + byteLabel(it) + "/s" }.orEmpty()
    return "$scope · $current$previous"
}

@Composable
private fun TrafficAlerts(reading: LiveReading, change: (Int) -> Unit) {
    val clock = remember { DateFormat.getTimeInstance(DateFormat.MEDIUM) }
    val colors = MaterialTheme.colorScheme
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("This watch", style = MaterialTheme.typography.titleMedium)
            Caption("Up to 20 events in memory. Sensitive data labels cover selected ShieldLark requests. Other apps’ encrypted contents are hidden.")
            if (!reading.domains) TextButton({ change(2) }) { Text("Review domain visibility") }
        }
        if (reading.findings.isEmpty()) item {
            Text("No events recorded in this watch")
        }
        items(reading.findings) { event ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(raw(clock.format(Date(event.time)) + if (event.count > 1) "  ×" + event.count else ""),
                        style = MaterialTheme.typography.labelMedium)
                    Text(event.title, fontWeight = FontWeight.Bold, color = if (event.type == FindingType.THREAT) colors.error else colors.onSurface)
                    when (event.type) {
                        FindingType.THREAT -> {
                            Text("DNS Guard blocked the lookup. This alone shows no data transfer.")
                            event.owner?.let { Text(raw(tr("DNS socket") + " · " + it)) }
                                ?: Caption("Android did not identify the requesting app.")
                            Caption("Close unexpected links. If you entered a password, change it in the official app.")
                        }
                        FindingType.TRANSFER -> {
                            val kind = checkNotNull(event.outbound)
                            Text(raw("ShieldLark · " + tr(kind.label)))
                            Caption(if (event.accepted) "The service accepted the request. This may be expected."
                                else "The service did not confirm success. It may have received data.")
                            Caption(kind.advice)
                        }
                        FindingType.RATE -> {
                            val flag = checkNotNull(event.signal)
                            Text(raw(rateDetail(flag)))
                            Caption(when (flag.previous) {
                                null -> "Sustained heavy traffic. There isn’t a baseline yet."
                                0L -> "Traffic rose from an idle baseline for several seconds."
                                else -> "The rate stayed at least five times the earlier median."
                            })
                            if (flag.own) Caption("ShieldLark counters can include forwarded VPN traffic.")
                            event.owner?.let { Text(raw(tr("Also active on the VPN") + " · " + it)) }
                            event.nearby?.let { nearby ->
                                val source = if (nearby.dns) tr("DNS lookup") else "ShieldLark · " + tr(nearby.purpose)
                                Text(raw("$source · " + nearby.host))
                            }
                            if (event.nearby != null || event.owner != null)
                                Caption("Observed at the same time. The cause is unconfirmed.")
                            else Caption(if (flag.upload) "Source unconfirmed. Check backups, file sharing and video calls."
                                else "Source unconfirmed. Check downloads, streaming and updates.")
                            TextButton({ change(3) }) { Text("Review app totals") }
                        }
                    }
                    if (event.type != FindingType.RATE) {
                        event.host?.let { Text(raw(it), fontWeight = FontWeight.SemiBold) }
                            ?: Caption("Domain unavailable or hidden")
                    }
                }
            }
        }
    }
}

@Composable
private fun LiveRates(reading: LiveReading, open: (String) -> Unit) {
    var own by rememberSaveable { mutableStateOf(false) }
    val sample = if (own) reading.app else reading.phone
    val vpn by VigilVpnService.connectionState.collectAsState()
    val guard by LocalVpnService.status.collectAsState()
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(!own, { own = false }, { Text("Whole phone") })
                FilterChip(own, { own = true }, { Text("ShieldLark") })
            }
            Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    val rate = sample.perSecond
                    Row(Modifier.fillMaxWidth()) {
                        Rate(Modifier.weight(1f), true, rate?.incoming)
                        Rate(Modifier.weight(1f), false, rate?.outgoing)
                    }
                    RateChart(sample.trend)
                    Text(when {
                        reading.elapsed == 0L -> "Measuring…"
                        sample.boot == null -> "Android counters unavailable"
                        rate == null -> "Waiting for the next sample"
                        else -> "Updates every second · Checks for spikes"
                    }, style = MaterialTheme.typography.labelMedium)
                }
            }
        }
        item {
            TotalsRow("Since opening or reset", sample.session.takeIf { sample.boot != null && reading.elapsed > 0 })
            if (sample.gaps) Caption("Counter gap or reset. Session totals cover measured intervals only.")
            HorizontalDivider(Modifier.padding(vertical = 10.dp))
            TotalsRow("Since phone restart", sample.boot)
        }
        item {
            if (own) Caption("Android counts data for ShieldLark’s app ID. This can include protection services and downloads.")
            else Caption("All network interfaces, including ShieldLark. VPN traffic may be counted more than once.")
            if (vpn == VpnState.CONNECTED || guard.state == GuardState.ACTIVE) {
                Caption("A network guard is active. Forwarded traffic can appear under ShieldLark.")
            }
            Caption("Byte counts cannot tell you what was sent or prove an app is private.")
        }
        item { WatchControl(reading.remaining) }
        item { OutlinedButton(onClick = { open("privacy_activity") }, modifier = Modifier.fillMaxWidth()) { Text("Review ShieldLark activity") } }
    }
}

@Composable
private fun Rate(modifier: Modifier, incoming: Boolean, bytes: Long?) {
    val colors = MaterialTheme.colorScheme
    Column(modifier) {
        Text(if (incoming) "↓ Incoming" else "↑ Outgoing", color = if (incoming) colors.primary else colors.tertiary,
            style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
        Text(raw(bytes?.let { byteLabel(it) + "/s" } ?: "—"), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    }
}

/** Paired bars share a scale. Missing samples leave gaps. Values are also available as text. */
@Composable
private fun RateChart(points: List<Bytes?>) {
    val colors = MaterialTheme.colorScheme
    val maximum = points.filterNotNull().maxOfOrNull { maxOf(it.incoming, it.outgoing) }?.coerceAtLeast(1L) ?: 1L
    val description = tr("Peak rate") + " " + byteLabel(maximum) + "/s"
    Canvas(Modifier.fillMaxWidth().height(118.dp).semantics {
        contentDescription = if (maximum > 1) description else ""
    }) {
        for (i in 0..3) {
            val y = size.height * i / 3f
            drawLine(colors.outlineVariant, Offset(0f, y), Offset(size.width, y))
        }
        val step = size.width / 60f
        points.forEachIndexed { index, p ->
            if (p == null) return@forEachIndexed
            val x = (60 - points.size + index) * step
            fun bar(dx: Float, amount: Long, incoming: Boolean) {
                if (amount <= 0) return
                val height = (amount.toFloat() * size.height / maximum).coerceAtLeast(1f)
                drawLine(if (incoming) colors.primary else colors.tertiary, Offset(dx, size.height),
                    Offset(dx, size.height - height), step * 0.38f, StrokeCap.Butt)
            }
            bar(x + step * .26f, p.incoming, true)
            bar(x + step * .74f, p.outgoing, false)
        }
    }
}

@Composable
private fun TotalsRow(label: String, totals: Bytes?) {
    Column(Modifier.fillMaxWidth()) {
        Text(label, style = MaterialTheme.typography.titleSmall)
        Text(raw(if (totals == null) "—" else "↓ " + byteLabel(totals.incoming) + "    ↑ " + byteLabel(totals.outgoing)),
            style = MaterialTheme.typography.bodyLarge)
    }
}

@Composable
private fun Caption(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun WatchControl(seconds: Int) {
    val ctx = LocalContext.current
    var blocked by remember { mutableStateOf(false) }
    fun start() { blocked = !TrafficService.start(ctx) }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        if (it) start() else blocked = true
    }
    Button(modifier = Modifier.fillMaxWidth(), onClick = {
        when {
            seconds > 0 -> TrafficService.stop(ctx)
            Build.VERSION.SDK_INT >= 33 && !app.vigil.security.core.Notifier.canNotify(ctx) ->
                permission.launch(Manifest.permission.POST_NOTIFICATIONS)
            else -> start()
        }
    }) {
        Text(if (seconds > 0) "Stop notification · $seconds s" else "Watch for 2 minutes")
    }
    if (blocked && seconds == 0) {
        Caption("Enable service notifications to watch outside ShieldLark.")
        TextButton(onClick = { ctx.safeStart(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
            .putExtra(Settings.EXTRA_APP_PACKAGE, ctx.packageName)) }) { Text("Notification settings") }
    } else Caption("Shows phone rates in a notification while you use other apps.")
}

@Composable
private fun RecentDomains(reading: LiveReading, open: (String) -> Unit) {
    val guard by LocalVpnService.status.collectAsState()
    val vpn by VigilVpnService.connectionState.collectAsState()
    val clock = remember { DateFormat.getTimeInstance(DateFormat.MEDIUM) }
    val active = guard.state == GuardState.ACTIVE || vpn == VpnState.CONNECTED
    var adsOnly by rememberSaveable { mutableStateOf(false) }
    var confirm by remember { mutableStateOf<String?>(null) }
    var saving by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }
    var revision by remember { mutableIntStateOf(0) }
    val scope = rememberCoroutineScope()
    val blocking = remember(active, revision, reading.domains) { DnsBlocker.adBlockingEnabled }
    val (seen, blocked) = AdServices.totals(reading.recent)
    val entries = reading.recent.filter { !adsOnly || it.tracker }
    val host = confirm?.takeIf { name -> reading.domains && entries.any { it.host == name && it.tracker } }
    if (host != null) AlertDialog(
        onDismissRequest = { if (!saving) confirm = null },
        title = { Text("Block future lookups?") },
        text = { Column {
            Text(raw(host), fontWeight = FontWeight.Bold)
            Text("Saves this domain and blocks it and its subdomains while the guard is active. Replaces any exact allow rule. Some features may stop working.")
            failure?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        } },
        confirmButton = {
            TextButton(enabled = !saving, onClick = {
                saving = true
                scope.launch {
                    val saved = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        runCatching { DnsBlocker.blockObserved(host) }.getOrDefault(false)
                    }
                    saving = false
                    if (saved) { revision++; confirm = null }
                    else failure = "Couldn’t save the rule. Check for a parent domain on your allow list."
                }
            }) { Text("Block domain") }
        },
        dismissButton = { TextButton(enabled = !saving, onClick = { confirm = null }) { Text("Cancel") } }
    )
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).toggleable(reading.domains, role = Role.Switch,
                onValueChange = { confirm = null; TrafficWatch.includeNames(it) }), verticalAlignment = Alignment.CenterVertically) {
                Text("Show domains", Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                Switch(checked = reading.domains, onCheckedChange = null)
            }
            Caption(if (reading.domains) "Up to 40 entries in memory. Turning this off clears the list and alert history."
                else "Turn on to see domains, available app names and ad or tracker lookups.")
        }
        item { TextButton(onClick = { open("ad_privacy") }) { Text("Ad privacy") } }
        if (!active) item {
            Text("Phone DNS monitoring inactive", style = MaterialTheme.typography.titleSmall)
            Caption("DNS Guard or ShieldLark VPN is needed to see and block ad and tracker lookups.")
            TextButton(onClick = { open("vpn") }) { Text("Open VPN / DNS Guard") }
        }
        if (reading.domains) {
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = !adsOnly, onClick = { adsOnly = false }, label = { Text("All") })
                    FilterChip(selected = adsOnly, onClick = { adsOnly = true }, label = { Text("Ads & trackers") })
                }
                if (active) {
                    Text(raw(tr("Ad and tracker lookups") + " · " + seen + "   " + tr("Blocked") + " · " + blocked),
                        style = MaterialTheme.typography.titleSmall)
                    if (DnsBlocker.adListSize == 0) Caption("Ad and tracker list unavailable")
                    else if (!blocking) {
                        TextButton(onClick = { DnsBlocker.adBlockingEnabled = true; revision++ }) { Text("Block known ads and trackers") }
                    } else Caption("Ad and tracker blocking on")
                }
                Caption(if (adsOnly) "Matches from the AdAway list. Counts include retries in the entries shown."
                    else "Lookups and request attempts don’t prove a transfer. Cached and encrypted lookups may be missing.")
            }
            if (entries.isEmpty()) item {
                Text(if (adsOnly) "No ad or tracker lookups in this list" else "No domain activity observed yet")
            }
            items(entries) { entry ->
                val name = AdServices.name(entry)
                val rule = remember(entry, revision) { entry.tracker && DnsBlocker.userBlocks(entry.host) }
                HorizontalDivider()
                if (entry.tracker) Text(name ?: "Ad or tracker", style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 8.dp))
                Text(raw(entry.host), fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 4.dp))
                if (entry.tracker) {
                    val ctx = LocalContext.current
                    val pkg = entry.owner
                    val label by key(pkg) { produceState<String?>(null, pkg) {
                        value = null
                        if (pkg != null) value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                            runCatching { ctx.packageManager.getApplicationInfo(pkg,0).loadLabel(ctx.packageManager)
                                .toString().filterNot(Char::isISOControl).take(72) }.getOrDefault(pkg)
                        }
                    } }
                    Text(raw(if (pkg == null) tr("App not identified") else listOfNotNull(label?.takeUnless { it == pkg }, pkg).joinToString(" · ")),
                        style=MaterialTheme.typography.bodySmall)
                }
                val origin = when {
                    entry.blocked -> "Blocked"
                    entry.dns -> "Allowed"
                    else -> "ShieldLark attempt"
                }
                Text(raw(tr(origin) + " · " + tr(entry.purpose)), style = MaterialTheme.typography.bodyMedium)
                Text(raw(clock.format(Date(entry.time)) + "   ×" + entry.count), style = MaterialTheme.typography.labelMedium)
                if (entry.tracker && !entry.blocked) {
                    if (rule) Caption("Block rule saved for future lookups")
                    else OutlinedButton(onClick = { failure = null; confirm = entry.host }) { Text("Block") }
                }
            }
            item { WatchControl(reading.remaining) }
        }
    }
}

@Composable
private fun AppTotals() {
    val ctx = LocalContext.current
    val owner = LocalLifecycleOwner.current
    var refresh by remember { mutableIntStateOf(0) }
    var report by remember { mutableStateOf<UsageReport?>(null) }
    var failed by remember { mutableStateOf(false) }
    LaunchedEffect(owner, refresh) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            report = null
            failed = false
            try { report = AppTraffic.today(ctx.applicationContext) }
            catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (_: Exception) { failed = true }
        }
    }
    val result = report
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("Today by app", style = MaterialTheme.typography.titleMedium)
            Caption("Android usage totals can lag. Wi-Fi and cellular data are sorted by outgoing volume. Tap an app for Android settings.")
        }
        when {
            failed -> item { Text("Android usage records unavailable") }
            result == null -> item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            !result.allowed -> item {
                Text("Usage access is optional", style = MaterialTheme.typography.titleSmall)
                Caption("Android grants access to app usage history as well as data totals. The live phone and ShieldLark meters work without it.")
                Button(onClick = { ctx.safeStart(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS, Uri.parse("package:" + ctx.packageName)),
                    Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }) { Text("Review usage access") }
            }
            else -> {
                item {
                    TextButton(onClick = { refresh++ }) { Text("Refresh app totals") }
                }
                if (!result.wifi || !result.mobile) item {
                    Text(when {
                        result.wifi -> "Wi-Fi only · Cellular records unavailable"
                        result.mobile -> "Cellular only · Wi-Fi records unavailable"
                        else -> "Network usage records unavailable"
                    })
                }
                if (result.apps.isEmpty() && (result.wifi || result.mobile)) item { Text("No app totals reported yet") }
                items(result.apps, key = { it.uid }) { row ->
                    Column(Modifier.fillMaxWidth().clickable(enabled = row.pkg != null, role = Role.Button) {
                        ctx.safeStart(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + row.pkg)))
                    }) {
                        TotalsRow(raw(row.label), row.bytes)
                        row.pkg?.let { Text(raw(it), style = MaterialTheme.typography.bodySmall) }
                        HorizontalDivider(Modifier.padding(top = 8.dp))
                    }
                }
            }
        }
        if (failed) item {
            TextButton(onClick = { refresh++ }) { Text("Refresh app totals") }
        }
    }
}
