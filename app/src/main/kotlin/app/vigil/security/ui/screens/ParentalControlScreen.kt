@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.raw
import android.app.TimePickerDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.vigil.security.parental.*
import app.vigil.security.parental.AppCategoryManager.AppCategory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.runtime.rememberCoroutineScope
import app.vigil.security.overlay.VigilAccessibilityService
import java.util.Calendar
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.expands
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.spoken
import app.vigil.security.ui.picture
import app.vigil.security.ui.asHeading

private const val RELOCK_MS = 60_000L

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ParentalControlScreen() {
    val context = LocalContext.current
    var pinSet by remember { mutableStateOf(ParentalPin.isSetup) }
    var authenticated by remember { mutableStateOf(false) }
    var skippedSetup by remember { mutableStateOf(false) }
    var showPinSetup by remember { mutableStateOf(false) }
    var parentPhone by remember { mutableStateOf(false) }
    var needCode by remember { mutableStateOf(!ParentalRecovery.hasCode) }
    var grant by remember { mutableStateOf<ParentalRecovery.Grant?>(null) }

    // Left open and put away, the page must not greet the child unlocked. A short trip to Android's settings and back is fine.
    val owner = androidx.lifecycle.compose.LocalLifecycleOwner.current
    DisposableEffect(owner) {
        var left = 0L
        val watch = androidx.lifecycle.LifecycleEventObserver { _, e ->
            val now = android.os.SystemClock.elapsedRealtime()
            if (e == androidx.lifecycle.Lifecycle.Event.ON_STOP) left = now
            else if (e == androidx.lifecycle.Lifecycle.Event.ON_START && left > 0 && now - left > RELOCK_MS && SettingsGuard.openMsLeft() == 0L) authenticated = false
        }
        owner.lifecycle.addObserver(watch)
        onDispose { owner.lifecycle.removeObserver(watch) }
    }

    if (parentPhone) { ParentPhonePage(onBack = { parentPhone = false }); return }

    // Forgot PIN, after a parent's phone or recovery code was checked: the old PIN is replaced only when the new one is confirmed.
    grant?.let { g ->
        PinSetupDialog(
            onSetup = { pin ->
                if (ParentalPin.resetWith(g, pin)) { authenticated = true; pinSet = true; needCode = !ParentalRecovery.hasCode }
                grant = null
            },
            onDismiss = { grant = null }
        )
    }
    // Shown after a new PIN, and once to parents whose PIN is older than recovery codes.
    if (pinSet && authenticated && needCode) RecoveryCodeDialog(onSaved = { needCode = false })

    if (showPinSetup) {
        PinSetupDialog(
            onSetup = { pin ->
                if (ParentalPin.setup(pin)) {
                    pinSet = true
                    authenticated = true
                    showPinSetup = false
                }
            },
            onDismiss = { showPinSetup = false }
        )
    }

    if (!pinSet && !skippedSetup) {
        ParentalSetupPrompt(onSetupPin = { showPinSetup = true }, onSkip = { skippedSetup = true }, onParentPhone = { parentPhone = true })
        return
    }

    if (pinSet && !authenticated) {
        ParentalLockedPage(onVerified = { authenticated = true }, onGrant = { grant = it })
        return
    }

    // Main parental controls UI
    var currentTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("Dashboard", "Limits", "Schedule", "Content", "Apps", "Safety")

    Column(modifier = Modifier.fillMaxSize()) {
        if (!pinSet) {
            Surface(color = MaterialTheme.colorScheme.errorContainer, modifier = Modifier.fillMaxWidth()) {
                Row(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("No PIN set: anyone with this phone can change these rules.",
                        style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                    TextButton(onClick = { showPinSetup = true }) { Text("Set PIN") }
                }
            }
        }
        ScrollableTabRow(selectedTabIndex = currentTab, edgePadding = 8.dp) {
            tabs.forEachIndexed { i, title ->
                Tab(selected = currentTab == i, onClick = { currentTab = i }, text = { Text(title) })
            }
        }
        when (currentTab) {
            0 -> DashboardTab()
            1 -> LimitsTab()
            2 -> ScheduleTab()
            3 -> ContentFilterTab()
            4 -> AppManagementTab()
            5 -> ParentalSafetyTab(onNewCode = { needCode = true }, onParentPhone = { parentPhone = true })
        }
    }
}

/* ══════════════════════════════════════════════════════════════
   TAB 1: DASHBOARD
   ══════════════════════════════════════════════════════════════ */

@Composable
private fun DashboardTab() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val config by ScreenTimeManager.configFlow.collectAsState()
    val enabled = config.enabled
    val totalMs by ScreenTimeManager.screenTimeToday.collectAsState()
    val accessibilityOn by VigilAccessibilityService.connected.collectAsState()
    var hasUsageAccess by remember { mutableStateOf(ScreenTimeManager.hasPermission()) }
    var overlayOk by remember { mutableStateOf(Settings.canDrawOverlays(context)) }
    var dailyUsage by remember { mutableStateOf<List<UsageDatabase.DailyAppUsage>>(emptyList()) }
    var weeklyTotals by remember { mutableStateOf<List<Pair<String, Long>>>(emptyList()) }
    var blockedEvents by remember { mutableStateOf<List<UsageDatabase.BlockedEvent>>(emptyList()) }
    var topApps by remember { mutableStateOf<List<UsageDatabase.DailyAppUsage>>(emptyList()) }
    var loaded by remember { mutableStateOf(false) }
    var reloadTick by remember { mutableIntStateOf(0) }
    var message by remember { mutableStateOf<String?>(null) }

    rememberOnResume {
        hasUsageAccess = ScreenTimeManager.hasPermission()
        overlayOk = Settings.canDrawOverlays(context)
        reloadTick++
    }
    // All database reads happen off the main thread, and refresh every 15 s while this tab is visible.
    LaunchedEffect(reloadTick, totalMs / 60_000L) {
        withContext(Dispatchers.IO) {
            if (hasUsageAccess) runCatching { ScreenTimeManager.refreshUsage() }
            val d = ScreenTimeManager.getDailyUsage()
            val w = ScreenTimeManager.getWeeklyTotals()
            val b = ScreenTimeManager.getBlockedEvents()
            val t = ScreenTimeManager.getTopApps(7)
            withContext(Dispatchers.Main) { dailyUsage = d; weeklyTotals = w; blockedEvents = b; topApps = t; loaded = true }
        }
    }
    LaunchedEffect(Unit) {
        while (true) { delay(15_000); reloadTick++ }
    }
    val blockedCount = blockedEvents.size

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Real enforcement status: usage access is required to measure, accessibility (or overlay) to block.
        if (!hasUsageAccess) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Text("Usage access is off", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                        Text("Without it ShieldLark cannot measure screen time, so no limit can be enforced and the numbers below stay empty.",
                            style = MaterialTheme.typography.bodySmall)
                        Spacer(Modifier.height(8.dp))
                        Button(onClick = { SettingsGuard.allowForAWhile(); ScreenTimeManager.requestPermission(context) }) { Text("Grant usage access") }
                    }
                }
            }
        }
        if (enabled && !accessibilityOn && !overlayOk) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Text("Nothing can block apps yet", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                        Text("Turn on the ShieldLark accessibility service so a blocked app can be sent to the home screen.",
                            style = MaterialTheme.typography.bodySmall)
                        Spacer(Modifier.height(8.dp))
                        Button(onClick = {
                            SettingsGuard.allowForAWhile()
                            app.vigil.security.core.A11y.open(context)
                        }) { Text("Open accessibility settings") }
                    }
                }
            }
        }
        message?.let { m ->
            item { Text(m, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
        }

        // Enable toggle
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = if (enabled) MaterialTheme.colorScheme.primaryContainer
                    else MaterialTheme.colorScheme.surfaceVariant
                )
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().toggleRow(enabled) { ScreenTimeManager.setEnabled(it) }.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Filled.Shield, "Parental Controls",
                        tint = if (enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Parental Controls", style = MaterialTheme.typography.titleMedium)
                        Text(
                            when {
                                !enabled -> "Off: no limits or schedules are applied"
                                !hasUsageAccess -> "On, but cannot measure usage yet"
                                !accessibilityOn && !overlayOk -> "On: measuring only, cannot block yet"
                                else -> "Active: measuring and enforcing"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(checked = enabled, onCheckedChange = null)
                }
            }
        }

        // Screen time gauge
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("Today's Screen Time", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(16.dp))
                    ScreenTimeGauge(
                        usedMs = totalMs,
                        limitMs = if (config.totalDailyMinutes > 0) (config.totalDailyMinutes + ScreenTimeManager.todayBonusMinutes()) * 60_000L else 0L
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(formatDuration(totalMs), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                    if (config.totalDailyMinutes > 0) {
                        Text("of ${config.totalDailyMinutes + ScreenTimeManager.todayBonusMinutes()} minutes allowed today",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }

        // Quick actions
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val pauseAll = config.pauseAllApps
                QuickActionChip(
                    icon = if (pauseAll) Icons.Filled.PauseCircle else Icons.Outlined.PauseCircle,
                    label = if (pauseAll) "Resume" else "Pause All",
                    onClick = { ScreenTimeManager.setPauseAll(!pauseAll) },
                    modifier = Modifier.weight(1f)
                )
                QuickActionChip(
                    icon = Icons.Outlined.Refresh,
                    label = "Sync Usage",
                    onClick = {
                        scope.launch {
                            val ok = withContext(Dispatchers.IO) { ScreenTimeManager.refreshUsage() }
                            message = if (ok) "Usage synced from the system." else "Usage access is off, so nothing could be read."
                            reloadTick++
                        }
                    },
                    modifier = Modifier.weight(1f)
                )
                QuickActionChip(
                    icon = Icons.Outlined.MoreTime,
                    label = "+15 Min Today",
                    onClick = {
                        ScreenTimeManager.addTodayBonus(15)
                        message = "Added 15 minutes for today (${ScreenTimeManager.todayBonusMinutes()} total). Saved limits are unchanged."
                    },
                    modifier = Modifier.weight(1f)
                )
            }
        }

        // Stats row
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatCard("Apps Used", dailyUsage.size.toString(), Icons.Outlined.Apps, Modifier.weight(1f))
                StatCard("Blocked", blockedCount.toString(), Icons.Outlined.Block, Modifier.weight(1f))
                StatCard("Sessions", dailyUsage.sumOf { it.sessionCount }.toString(), Icons.Outlined.TouchApp, Modifier.weight(1f))
            }
        }

        // Weekly chart
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("This Week", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(12.dp))
                    WeeklyBarChart(weeklyTotals)
                }
            }
        }

        // Top apps
        item {
            Text("Most Used Apps", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
        }
        if (topApps.isEmpty() && loaded) {
            item {
                Text(if (hasUsageAccess) "No app usage recorded yet." else "Grant usage access to see which apps are used.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        items(topApps.take(5)) { app ->
            AppUsageRow(app)
        }

        // Blocked events
        if (blockedCount > 0) {
            item {
                Text("Recent Blocks", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
            }
            val blocked = blockedEvents.take(5)
            items(blocked.size) { index ->
                BlockedEventRow(blocked[index]) { pkg ->
                    message = if (ScreenTimeManager.requestExtension(pkg)) "Granted 5 more minutes."
                    else "No extensions left today for this app."
                }
            }
        }
    }
}

/* ══════════════════════════════════════════════════════════════
   TAB 2: LIMITS
   ══════════════════════════════════════════════════════════════ */

@Composable
private fun LimitsTab() {
    val config by ScreenTimeManager.configFlow.collectAsState()
    var apps by remember { mutableStateOf<List<AppCategoryManager.AppInfo>>(emptyList()) }
    LaunchedEffect(Unit) { apps = withContext(Dispatchers.IO) { AppCategoryManager.getUserApps() } }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Total daily limit
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Total Daily Limit", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    var totalMin by remember { mutableIntStateOf(config.totalDailyMinutes) }
                    Text(if (totalMin == 0) "Unlimited" else "${totalMin / 60}h ${totalMin % 60}m",
                        style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Bold)
                    Slider(
                        value = totalMin.toFloat(),
                        onValueChange = { totalMin = it.toInt() },
                        onValueChangeFinished = { ScreenTimeManager.setTotalLimit(totalMin) },
                        valueRange = 0f..480f,
                        steps = 31,
                        modifier = Modifier.spoken("Total Daily Limit", if (totalMin == 0) "Unlimited" else "${totalMin / 60} hours ${totalMin % 60} minutes")
                    )
                    Text("0 = unlimited • max 8 hours",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        // Break reminders
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Break Reminders", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    val intervals = listOf(0, 30, 45, 60)
                    val labels = listOf("Off", "30 min", "45 min", "60 min")
                    val selected = intervals.indexOf(config.breakIntervalMinutes).coerceAtLeast(0)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        labels.forEachIndexed { i, label ->
                            FilterChip(
                                selected = selected == i,
                                onClick = {
                                    ScreenTimeManager.setBreakInterval(intervals[i])
                                },
                                label = { Text(label) }
                            )
                        }
                    }
                }
            }
        }

        // Category limits
        item {
            Text("Category Limits", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
        }
        val categories = listOf(
            AppCategory.SOCIAL_MEDIA, AppCategory.GAMES, AppCategory.ENTERTAINMENT,
            AppCategory.SHOPPING, AppCategory.BROWSER, AppCategory.NEWS
        )
        items(categories) { cat ->
            val catApps = apps.filter { it.effectiveCategory == cat }
            if (catApps.isNotEmpty()) {
                CategoryLimitCard(cat, config.categoryLimits[cat.name] ?: 0) { min ->
                    ScreenTimeManager.setCategoryLimit(cat.name, min)
                }
            }
        }

        // Per-app limits
        item {
            Text("Per-App Limits", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
            Text("Set individual time limits for specific apps",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        items(apps.filter { it.effectiveCategory != AppCategory.SYSTEM }, key = { it.packageName }) { app ->
            AppLimitCard(app, config.appLimits[app.packageName] ?: 0) { min ->
                ScreenTimeManager.setAppLimit(app.packageName, min)
            }
        }
    }
}

/* ══════════════════════════════════════════════════════════════
   TAB 3: SCHEDULE
   ══════════════════════════════════════════════════════════════ */

@Composable
private fun ScheduleTab() {
    val config by ScreenTimeManager.configFlow.collectAsState()

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Bedtime
        item {
            ScheduleCard(
                title = "Bedtime",
                description = "Block all non-essential apps during sleep hours",
                icon = Icons.Filled.Bedtime,
                schedule = config.bedtime,
                onUpdate = { ScreenTimeManager.setBedtime(it) }
            )
        }

        // Downtime (school)
        item {
            ScheduleCard(
                title = "Downtime",
                description = "Limit apps during school, study, or focus time",
                icon = Icons.Filled.School,
                schedule = config.downtime,
                onUpdate = { ScreenTimeManager.setDowntime(it) }
            )
        }

        // Always allowed
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Always Allowed", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                    Text("These apps are never blocked, even during bedtime or downtime",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(12.dp))
                    config.alwaysAllowed.forEach { pkg ->
                        val label = AppCategoryManager.getAppInfo(pkg)?.label ?: pkg.substringAfterLast(".")
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(Icons.Filled.CheckCircle, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                            if (!ScreenTimeManager.isDefaultAlwaysAllowed(pkg)) {
                                IconButton(onClick = { ScreenTimeManager.removeAlwaysAllowed(pkg) },
                                    modifier = Modifier.size(48.dp)) {
                                    Icon(Icons.Filled.Close, "Remove", modifier = Modifier.size(16.dp))
                                }
                            }
                        }
                    }
                }
            }
        }

        item {
            var showAdd2 by remember { mutableStateOf(false) }
            if (showAdd2) {
                AppPickerDialog(
                    title = "Always allow an app",
                    exclude = config.alwaysAllowed,
                    onPick = { ScreenTimeManager.addAlwaysAllowed(it); showAdd2 = false },
                    onDismiss = { showAdd2 = false }
                )
            }
            OutlinedButton(onClick = { showAdd2 = true }) {
                Icon(Icons.Filled.Add, null, modifier = Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)); Text("Add always-allowed app")
            }
        }

        // Extension settings
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Time Extensions", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                    Text("Allow 'Just 5 more minutes' when a limit is reached",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(12.dp))
                    var maxExt by remember { mutableIntStateOf(config.maxExtensionsPerDay) }
                    Text("Max extensions per app per day: $maxExt", style = MaterialTheme.typography.bodyMedium)
                    Slider(
                        value = maxExt.toFloat(),
                        onValueChange = { maxExt = it.toInt() },
                        onValueChangeFinished = {
                            ScreenTimeManager.setMaxExtensions(maxExt)
                        },
                        valueRange = 0f..5f,
                        steps = 4,
                        modifier = Modifier.spoken("Max extensions per day", "$maxExt")
                    )
                }
            }
        }
    }
}

/* ══════════════════════════════════════════════════════════════
   TAB 4: CONTENT FILTER
   ══════════════════════════════════════════════════════════════ */

@Composable
private fun ContentFilterTab() {
    var filterConfig by remember { mutableStateOf(ContentFilter.getConfig()) }
    var stats by remember { mutableStateOf(ContentFilter.FilterStats(0, emptyMap())) }
    LaunchedEffect(filterConfig) { stats = withContext(Dispatchers.IO) { ContentFilter.getStats() } }
    val guardOn by app.vigil.security.vpnguard.LocalVpnService.isActive.collectAsState()
    val vpnState by app.vigil.security.vpnguard.VigilVpnService.connectionState.collectAsState()
    val filterState by rememberWebFilterState(filterConfig.enabled, guardOn, vpnState)
    val filtering = filterState == WebFilterState.EVERY_APP || filterState == WebFilterState.BROWSERS
    var showCredits by remember { mutableStateOf(false) }
    if (showCredits) ListCreditsDialog(onDismiss = { showCredits = false })

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = if (filtering) MaterialTheme.colorScheme.primaryContainer
                    else MaterialTheme.colorScheme.surfaceVariant
                )) {
                Row(modifier = Modifier.fillMaxWidth().toggleRow(filterConfig.enabled) {
                        ContentFilter.updateConfig(filterConfig.copy(enabled = it))
                        filterConfig = ContentFilter.getConfig()
                    }.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.FilterAlt, null)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Web Content Filter", style = MaterialTheme.typography.titleMedium)
                        Text(when {
                            !filterConfig.enabled -> "Off: no sites are filtered"
                            filtering -> "Blocked ${stats.totalBlocked} times today"
                            filterState == WebFilterState.CHECKING -> "On: checking that it works"
                            else -> "On, but nothing is being filtered yet"
                        },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = filterConfig.enabled, onCheckedChange = null)
                }
            }
        }

        // What really enforces the filter right now, proven by a test lookup rather than by a switch.
        if (filterConfig.enabled) item { WebFilterStatusCard(filterState) }

        // Safe search
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(modifier = Modifier.fillMaxWidth().toggleRow(filterConfig.safeSearchEnabled) {
                            ContentFilter.updateConfig(filterConfig.copy(safeSearchEnabled = it))
                            filterConfig = ContentFilter.getConfig()
                        }, verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Outlined.Search, null, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Safe Search", style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                        Switch(checked = filterConfig.safeSearchEnabled, onCheckedChange = null)
                    }
                    Text("Forces safe search on Google, Bing and DuckDuckGo, and Restricted Mode on YouTube, at the network level. " +
                        if (filterState == WebFilterState.EVERY_APP) "Working now." else "Not working now: it needs Network Guard or the ShieldLark VPN.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(8.dp))
                    Row(modifier = Modifier.fillMaxWidth().toggleRow(filterConfig.youtubeRestricted) {
                            ContentFilter.updateConfig(filterConfig.copy(youtubeRestricted = it))
                            filterConfig = ContentFilter.getConfig()
                        }, verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Outlined.OndemandVideo, null, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("YouTube Restricted Mode", style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                        Switch(checked = filterConfig.youtubeRestricted, onCheckedChange = null)
                    }
                }
            }
        }

        // Category toggles
        item { Text("Filter Categories", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium) }
        items(ContentFilter.availableCategories) { cat ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(modifier = Modifier.fillMaxWidth().toggleRow(cat.name in filterConfig.blockedCategories) {
                            ContentFilter.setCategoryEnabled(cat, it)
                            filterConfig = ContentFilter.getConfig()
                        }.padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(cat.label, style = MaterialTheme.typography.bodyLarge)
                        Text(cat.description, style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        ContentFilter.lists[cat.name]?.let { l ->
                            Text("%,d sites, list from %s".format(l.count, l.date.substringBefore(" (").substringBeforeLast(" ")),
                                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    Switch(checked = cat.name in filterConfig.blockedCategories, onCheckedChange = null)
                }
            }
        }

        item {
            Column {
                Text("ShieldLark offers only categories it has a published list for. No list is complete, so add any site you want blocked below.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                val retired = ContentFilter.retiredCategories
                if (retired.isNotEmpty()) Text("No longer offered: ${retired.joinToString { it.label }}. They had little or no real list behind them.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                TextButton(onClick = { showCredits = true }) { Text("Where the lists come from") }
            }
        }

        // Custom block/allow lists
        item {
            var showBlocklistDialog by remember { mutableStateOf(false) }
            var showAllowlistDialog by remember { mutableStateOf(false) }
            if (showBlocklistDialog) {
                DomainListDialog(
                    title = "Blocked sites",
                    domains = filterConfig.customBlocklist,
                    onAdd = { ContentFilter.addToBlocklist(it); filterConfig = ContentFilter.getConfig() },
                    onRemove = { ContentFilter.removeFromBlocklist(it); filterConfig = ContentFilter.getConfig() },
                    onDismiss = { showBlocklistDialog = false }
                )
            }
            if (showAllowlistDialog) {
                DomainListDialog(
                    title = "Always-allowed sites",
                    domains = filterConfig.customAllowlist,
                    onAdd = { ContentFilter.addToAllowlist(it); filterConfig = ContentFilter.getConfig() },
                    onRemove = { ContentFilter.removeFromAllowlist(it); filterConfig = ContentFilter.getConfig() },
                    onDismiss = { showAllowlistDialog = false }
                )
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Custom Lists", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        OutlinedButton(onClick = { showBlocklistDialog = true }) {
                            Icon(Icons.Outlined.Block, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Blocklist (${filterConfig.customBlocklist.size})")
                        }
                        OutlinedButton(onClick = { showAllowlistDialog = true }) {
                            Icon(Icons.Outlined.CheckCircle, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Allowlist (${filterConfig.customAllowlist.size})")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DomainListDialog(
    title: String, domains: Set<String>,
    onAdd: (String) -> Unit, onRemove: (String) -> Unit, onDismiss: () -> Unit
) {
    var input by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                OutlinedTextField(
                    value = input, onValueChange = { input = it },
                    label = { Text("example.com") }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                Button(onClick = {
                    val d = input.trim().lowercase().removePrefix("https://").removePrefix("http://").removePrefix("www.").substringBefore("/")
                    if (d.contains('.') && !d.contains(' ')) { onAdd(d); input = "" }
                }, enabled = input.isNotBlank()) { Text("Add") }
                Spacer(Modifier.height(8.dp))
                if (domains.isEmpty()) {
                    Text("Nothing here yet.", style = MaterialTheme.typography.bodySmall)
                } else {
                    LazyColumn(modifier = Modifier.heightIn(max = 240.dp)) {
                        items(domains.sorted(), key = { it }) { d ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(d, modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                                IconButton(onClick = { onRemove(d) }) { Icon(Icons.Filled.Close, "Remove $d") }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Done") } }
    )
}

@Composable
private fun AppPickerDialog(title: String, exclude: Set<String>, onPick: (String) -> Unit, onDismiss: () -> Unit) {
    var apps by remember { mutableStateOf<List<AppCategoryManager.AppInfo>>(emptyList()) }
    LaunchedEffect(Unit) { apps = withContext(Dispatchers.IO) { AppCategoryManager.getUserApps() } }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            val choices = apps.filter { it.packageName !in exclude }
            if (choices.isEmpty()) Text("No apps to add.")
            else LazyColumn(modifier = Modifier.heightIn(max = 320.dp)) {
                items(choices, key = { it.packageName }) { app ->
                    Text(raw(app.label), modifier = Modifier.fillMaxWidth().clickable(role = Role.Button) { onPick(app.packageName) }.padding(vertical = 12.dp))
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

/* ══════════════════════════════════════════════════════════════
   TAB 5: APP MANAGEMENT
   ══════════════════════════════════════════════════════════════ */

@Composable
private fun AppManagementTab() {
    var tick by remember { mutableIntStateOf(0) }
    var apps by remember { mutableStateOf<List<AppCategoryManager.AppInfo>>(emptyList()) }
    var pending by remember { mutableStateOf<List<AppCategoryManager.AppInfo>>(emptyList()) }
    LaunchedEffect(tick) {
        withContext(Dispatchers.IO) {
            val a = AppCategoryManager.getUserApps()
            val p = AppCategoryManager.getPendingApprovals()
            withContext(Dispatchers.Main) { apps = a; pending = p }
        }
    }
    var approvalMode by remember { mutableStateOf(AppCategoryManager.approvalModeEnabled) }
    var selectedCategory by remember { mutableStateOf<AppCategory?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Approval mode
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(modifier = Modifier.fillMaxWidth().toggleRow(approvalMode) {
                        approvalMode = it; AppCategoryManager.approvalModeEnabled = it
                    }.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.VerifiedUser, null)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text("App Approval Mode", style = MaterialTheme.typography.titleMedium)
                        Text(if (approvalMode) "New installs are blocked until you approve them, also while Screen Time is off" else "Off: new installs are allowed",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = approvalMode, onCheckedChange = null)
                }
            }
        }

        // Pending approvals
        if (pending.isNotEmpty()) {
            item {
                Text("Pending Approval (${pending.size})", style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.error)
            }
            items(pending) { app ->
                Card(modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.3f))) {
                    Row(modifier = Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(raw(app.label), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Bold)
                            Text(raw(app.packageName), style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        IconButton(onClick = { AppCategoryManager.approveApp(app.packageName); tick++ }) {
                            Icon(Icons.Filled.Check, "Approve", tint = MaterialTheme.colorScheme.primary)
                        }
                        IconButton(onClick = { AppCategoryManager.denyApp(app.packageName); tick++ }) {
                            Icon(Icons.Filled.Close, "Deny", tint = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }

        // Category filter chips
        item {
            Text("Installed Apps", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                item {
                    FilterChip(selected = selectedCategory == null, onClick = { selectedCategory = null },
                        label = { Text("All") })
                }
                items(AppCategory.entries.filter { cat -> apps.any { it.effectiveCategory == cat } }) { cat ->
                    FilterChip(selected = selectedCategory == cat, onClick = { selectedCategory = cat },
                        label = { Text(cat.label) })
                }
            }
        }

        val filtered = if (selectedCategory != null) apps.filter { it.effectiveCategory == selectedCategory } else apps
        items(filtered, key = { it.packageName }) { app ->
            var expanded by remember { mutableStateOf(false) }
            Card(modifier = Modifier.fillMaxWidth().expands(expanded).clickable(role = Role.Button) { expanded = !expanded }) {
                Column(modifier = Modifier.padding(16.dp).animateContentSize()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(raw(app.label), style = MaterialTheme.typography.bodyLarge)
                            Text("${app.effectiveCategory.icon} ${app.effectiveCategory.label}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (!app.isApproved) {
                            Icon(Icons.Filled.Block, "Blocked", tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(20.dp))
                        }
                        Icon(if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore, null)
                    }
                    AnimatedVisibility(expanded) {
                        Column(modifier = Modifier.padding(top = 8.dp)) {
                            Text("Package: ${app.packageName}", style = MaterialTheme.typography.bodySmall)
                            var usage by remember { mutableLongStateOf(0L) }
                            LaunchedEffect(app.packageName) { usage = withContext(Dispatchers.IO) { ScreenTimeManager.getAppUsageToday(app.packageName) } }
                            Text("Today: ${formatDuration(usage)}", style = MaterialTheme.typography.bodySmall)
                            Spacer(Modifier.height(8.dp))
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                if (app.isApproved) {
                                    OutlinedButton(onClick = { AppCategoryManager.denyApp(app.packageName); tick++ },
                                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)) {
                                        Text("Block")
                                    }
                                } else {
                                    Button(onClick = { AppCategoryManager.approveApp(app.packageName); tick++ }) { Text("Unblock") }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/* ══════════════════════════════════════════════════════════════
   SHARED COMPOSABLES
   ══════════════════════════════════════════════════════════════ */

@Composable
private fun ScreenTimeGauge(usedMs: Long, limitMs: Long) {
    val fraction = if (limitMs > 0) (usedMs.toFloat() / limitMs).coerceIn(0f, 1f) else 0f
    val color = when {
        fraction >= 1f -> MaterialTheme.colorScheme.error
        fraction >= 0.8f -> Color(0xFFFF9800).readable()
        else -> MaterialTheme.colorScheme.primary
    }
    val trackColor = MaterialTheme.colorScheme.outlineVariant

    Canvas(modifier = Modifier.size(120.dp).picture(if (limitMs > 0) "${(fraction * 100).toInt()}% of today's limit used" else "No daily limit")) {
        val stroke = 12.dp.toPx()
        val pad = stroke / 2
        drawArc(trackColor, 135f, 270f, false, topLeft = Offset(pad, pad),
            size = Size(size.width - stroke, size.height - stroke), style = Stroke(stroke, cap = StrokeCap.Round))
        if (limitMs > 0) {
            drawArc(color, 135f, 270f * fraction, false, topLeft = Offset(pad, pad),
                size = Size(size.width - stroke, size.height - stroke), style = Stroke(stroke, cap = StrokeCap.Round))
        }
    }
}

@Composable
private fun WeeklyBarChart(data: List<Pair<String, Long>>) {
    val maxMs = (data.maxOfOrNull { it.second } ?: 0L).coerceAtLeast(1L)
    val dayNames = listOf("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
    Row(modifier = Modifier.fillMaxWidth().heightIn(min = 100.dp), horizontalArrangement = Arrangement.SpaceEvenly,
        verticalAlignment = Alignment.Bottom) {
        data.forEach { (dayKey, ms) ->
            val h = if (maxMs > 0) (ms.toFloat() / maxMs * 80).dp else 4.dp
            val label = runCatching {
                val p = dayKey.split("-").map { it.toInt() }
                val c = Calendar.getInstance().apply { set(p[0], p[1] - 1, p[2]) }
                dayNames[c.get(Calendar.DAY_OF_WEEK) - 1]
            }.getOrDefault("")
            Column(Modifier.picture("$label, ${formatDuration(ms)}"), horizontalAlignment = Alignment.CenterHorizontally) {
                Box(modifier = Modifier.width(24.dp).height(h.coerceAtLeast(4.dp))
                    .clip(RoundedCornerShape(topStart = 4.dp, topEnd = 4.dp))
                    .background(MaterialTheme.colorScheme.primary))
                Text(label, style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}

@Composable
private fun StatCard(title: String, value: String, icon: ImageVector, modifier: Modifier = Modifier) {
    Card(modifier = modifier) {
        Column(modifier = Modifier.padding(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
            Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(title, style = MaterialTheme.typography.labelSmall)
        }
    }
}

@Composable
private fun QuickActionChip(icon: ImageVector, label: String, onClick: () -> Unit, modifier: Modifier = Modifier) {
    OutlinedCard(modifier = modifier.clickable(role = Role.Button) { onClick() }) {
        Column(modifier = Modifier.padding(12.dp).fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(24.dp))
            Spacer(Modifier.height(4.dp))
            Text(label, style = MaterialTheme.typography.labelSmall, textAlign = TextAlign.Center)
        }
    }
}

@Composable
private fun AppUsageRow(app: UsageDatabase.DailyAppUsage) {
    val context = LocalContext.current
    val label = remember(app.packageName) {
        runCatching { context.packageManager.getApplicationLabel(
            context.packageManager.getApplicationInfo(app.packageName, 0)).toString()
        }.getOrDefault(app.packageName.substringAfterLast("."))
    }
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(modifier = Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                Text(label, style = MaterialTheme.typography.bodyMedium)
                Text(app.category, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text(formatDuration(app.totalMs), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
private fun BlockedEventRow(event: UsageDatabase.BlockedEvent, onExtend: (String) -> Unit) {
    val context = LocalContext.current
    val label = remember(event.packageName) {
        runCatching { context.packageManager.getApplicationLabel(
            context.packageManager.getApplicationInfo(event.packageName, 0)).toString()
        }.getOrDefault(event.packageName.substringAfterLast("."))
    }
    Card(modifier = Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(
        containerColor = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.2f))) {
        Row(modifier = Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Block, null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(8.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(label, style = MaterialTheme.typography.bodyMedium)
                Text(event.reason, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            TextButton(onClick = { onExtend(event.packageName) }) { Text("+5 min") }
        }
    }
}

@Composable
private fun CategoryLimitCard(category: AppCategory, currentMinutes: Int, onUpdate: (Int) -> Unit) {
    var minutes by remember { mutableIntStateOf(currentMinutes) }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("${category.icon} ${category.label}", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                Text(if (minutes == 0) "No limit" else "${minutes}m", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Bold)
            }
            Slider(
                value = minutes.toFloat(),
                onValueChange = { minutes = it.toInt() },
                onValueChangeFinished = { onUpdate(minutes) },
                valueRange = 0f..240f,
                steps = 15,
                modifier = Modifier.spoken("${category.label} limit", if (minutes == 0) "No limit" else "$minutes minutes")
            )
        }
    }
}

@Composable
private fun AppLimitCard(app: AppCategoryManager.AppInfo, currentMinutes: Int, onUpdate: (Int) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    var minutes by remember { mutableIntStateOf(currentMinutes) }
    Card(modifier = Modifier.fillMaxWidth().expands(expanded).clickable(role = Role.Button) { expanded = !expanded }) {
        Column(modifier = Modifier.padding(12.dp).animateContentSize()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(raw(app.label), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                Text(if (minutes == 0) "∞" else "${minutes}m", Modifier.spoken(if (minutes == 0) "No limit" else "$minutes minutes"),
                    style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold,
                    color = if (minutes > 0) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                Icon(if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore, null, modifier = Modifier.size(20.dp))
            }
            AnimatedVisibility(expanded) {
                Column(modifier = Modifier.padding(top = 8.dp)) {
                    Slider(
                        value = minutes.toFloat(),
                        onValueChange = { minutes = it.toInt() },
                        onValueChangeFinished = { onUpdate(minutes) },
                        valueRange = 0f..240f,
                        steps = 15,
                        modifier = Modifier.spoken("${app.label} limit", if (minutes == 0) "Unlimited" else "$minutes minutes")
                    )
                    Text(if (minutes == 0) "Unlimited" else "$minutes minutes per day",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun ScheduleCard(
    title: String, description: String, icon: ImageVector,
    schedule: ScreenTimeManager.Schedule, onUpdate: (ScreenTimeManager.Schedule) -> Unit
) {
    var enabled by remember { mutableStateOf(schedule.enabled) }
    var startH by remember { mutableIntStateOf(schedule.startHour) }
    var startM by remember { mutableIntStateOf(schedule.startMinute) }
    var endH by remember { mutableIntStateOf(schedule.endHour) }
    var endM by remember { mutableIntStateOf(schedule.endMinute) }
    var days by remember { mutableStateOf(schedule.daysOfWeek) }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(modifier = Modifier.toggleRow(enabled) {
                    enabled = it
                    onUpdate(schedule.copy(enabled = it, startHour = startH, startMinute = startM,
                        endHour = endH, endMinute = endM, daysOfWeek = days))
                }, verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, null, tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(title, style = MaterialTheme.typography.titleMedium)
                    Text(description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked = enabled, onCheckedChange = null)
            }

            AnimatedVisibility(enabled) {
                Column(modifier = Modifier.padding(top = 12.dp)) {
                    // Time pickers (system dialogs)
                    val ctx = LocalContext.current
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text("Start", style = MaterialTheme.typography.labelSmall)
                            TextButton(onClick = {
                                TimePickerDialog(ctx, { _, h, m -> startH = h; startM = m }, startH, startM, true).show()
                            }) {
                                Text("%02d:%02d".format(startH, startM), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                            }
                        }
                        Text("to", modifier = Modifier.align(Alignment.CenterVertically))
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text("End", style = MaterialTheme.typography.labelSmall)
                            TextButton(onClick = {
                                TimePickerDialog(ctx, { _, h, m -> endH = h; endM = m }, endH, endM, true).show()
                            }) {
                                Text("%02d:%02d".format(endH, endM), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                    if (startH * 60 + startM > endH * 60 + endM) {
                        Text("Runs overnight: from the start time until the end time the next morning.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }

                    Spacer(Modifier.height(12.dp))

                    // Day of week chips
                    val dayLabels = listOf("S", "M", "T", "W", "T", "F", "S")
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                        dayLabels.forEachIndexed { i, label ->
                            val dayNum = i + 1
                            val selected = dayNum in days
                            Box(
                                modifier = Modifier
                                    .size(36.dp)
                                    .clip(CircleShape)
                                    .background(if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceVariant)
                                    .clickable(role = Role.Button) {
                                        days = if (selected) days - dayNum else days + dayNum
                                    },
                                contentAlignment = Alignment.Center
                            ) {
                                Text(label, color = if (selected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant,
                                    style = MaterialTheme.typography.labelMedium)
                            }
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    if (days.isEmpty()) {
                        Text("Pick at least one day, otherwise this schedule never applies.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                    Button(onClick = {
                        onUpdate(ScreenTimeManager.Schedule(enabled, startH, startM, endH, endM, days))
                    }, modifier = Modifier.fillMaxWidth()) {
                        Text("Save Schedule")
                    }
                }
            }
        }
    }
}

/* ══════════════════════════════════════════════════════════════
   PIN DIALOGS
   ══════════════════════════════════════════════════════════════ */

@Composable
private fun PinSetupDialog(onSetup: (String) -> Unit, onDismiss: () -> Unit) {
    var pin by remember { mutableStateOf("") }
    var confirmPin by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var step by remember { mutableIntStateOf(1) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (step == 1) "Set Parental PIN" else "Confirm PIN") },
        text = {
            Column {
                if (step == 1) {
                    Text("Create a 6-digit PIN to protect parental controls. Choose one your child doesn't know. Next, you get a recovery code in case you forget it.")
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = pin, onValueChange = { if (it.length <= 6 && it.all { c -> c.isDigit() }) pin = it },
                        label = { Text("6-digit PIN") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                } else {
                    Text("Enter the PIN again to confirm")
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = confirmPin, onValueChange = { if (it.length <= 6 && it.all { c -> c.isDigit() }) confirmPin = it },
                        label = { Text("Confirm PIN") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                if (error.isNotEmpty()) {
                    Text(error, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(onClick = {
                if (step == 1) {
                    if (pin.length != 6) { error = "PIN must be exactly 6 digits"; return@Button }
                    step = 2; error = ""
                } else {
                    if (confirmPin != pin) { error = "PINs don't match"; return@Button }
                    onSetup(pin)
                }
            }) { Text(if (step == 1) "Next" else "Create") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun ParentalSetupPrompt(onSetupPin: () -> Unit, onSkip: () -> Unit, onParentPhone: () -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Icon(Icons.Filled.FamilyRestroom, null, modifier = Modifier.size(64.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(16.dp))
        Text("Parental Controls", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineMedium)
        Spacer(Modifier.height(8.dp))
        Text("Set up a PIN to protect these settings from your child. Limits only apply once you grant usage access and turn controls on.",
            style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(24.dp))
        Button(onClick = onSetupPin, modifier = Modifier.fillMaxWidth()) { Text("Set Up PIN") }
        Spacer(Modifier.height(8.dp))
        TextButton(onClick = onSkip) { Text("Skip for now") }
        TextButton(onClick = onParentPhone) { Text("This is the parent's phone") }
    }
}

/* ── Helpers ── */

private fun formatDuration(ms: Long): String {
    val totalMin = ms / 60_000
    val hours = totalMin / 60
    val minutes = totalMin % 60
    return when {
        hours > 0 -> "${hours}h ${minutes}m"
        minutes > 0 -> "${minutes}m"
        else -> "<1m"
    }
}
