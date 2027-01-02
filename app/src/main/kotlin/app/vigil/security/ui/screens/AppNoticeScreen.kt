package app.vigil.security.ui.screens

import app.vigil.security.identity.PrivacyActivity
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.identity.AppNotice
import app.vigil.security.identity.AdNoticeWatch
import app.vigil.security.identity.AdNotice
import app.vigil.security.identity.AdSignals
import app.vigil.security.identity.NoticeRecord
import androidx.compose.runtime.saveable.rememberSaveable
import app.vigil.security.identity.PrivacySwitches
import app.vigil.security.edition.Edition
import app.vigil.security.overlay.VigilAccessibilityService
import kotlinx.coroutines.*

private data class NoticeApp(val pkg: String, val label: String, val signals: List<String> = emptyList())

private val sales = setOf(AdNotice.Risk.DEFAULT_SALE, AdNotice.Risk.SALE, AdNotice.Risk.SALE_CHOICE)
private val NoticeRecord.previous get() = unavailable || revision < 1
private val NoticeRecord.saleRisk: AdNotice.Risk?
    get() = if (previous) null else (sale?.takeIf { it in sales } ?: risk.takeIf { it in sales })

private fun saleSetting(allowed: Boolean?) = when (allowed) {
    true -> "Data sale permission · last seen on"
    false -> "Data sale permission · last seen off"
    null -> "Data sale permission unknown"
}

@Composable
private fun NoticeSummary(record: NoticeRecord?) {
    val policy = when {
        record == null -> "Notice not checked"
        record.previous -> "Notice unavailable"
        else -> record.saleRisk?.title ?: record.risk.title
    }
    Text(policy, style = MaterialTheme.typography.labelMedium)
    if (record?.saleRisk != null && record.risk != record.saleRisk)
        Text(record.risk.title, style = MaterialTheme.typography.bodySmall)
}

@Composable
internal fun AppNoticeScreen(startAds: Boolean = false, back: () -> Unit) {
    var tab by rememberSaveable { mutableIntStateOf(if (startAds) 1 else 0) }
    val ads = tab == 1
    val saleTab = tab == 0
    val automatic by AdNoticeWatch.records.collectAsState()
    // A one-off check stays in this screen only, even when background checks are off.
    var manual by remember { mutableStateOf(emptyMap<String, NoticeRecord>()) }
    val saved = remember(automatic, manual) {
        automatic + manual.filter { (pkg, record) -> record.attempted >= (automatic[pkg]?.attempted ?: 0L) }
    }
    val switches by PrivacySwitches.session.collectAsState()
    fun observed(app: NoticeApp) = switches?.takeIf { it.pkg == app.pkg }?.let { AdSignals.observed(it.values) }
    fun allowed(app: NoticeApp) = switches?.takeIf { it.pkg == app.pkg }?.let { PrivacySwitches.saleAllowed(it.values) }
    val context = LocalContext.current
    var apps by remember { mutableStateOf<List<NoticeApp>?>(null) }
    var selected by remember { mutableStateOf<String?>(null) }
    var search by remember { mutableStateOf("") }
    val state = rememberLazyListState()
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) {
            runCatching { AdNoticeWatch.load(context) }
            val pm = context.packageManager
            val launcher = runCatching { pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),0)
                .map { it.activityInfo.packageName }.toSet() }.getOrDefault(emptySet())
            runCatching { pm.getInstalledApplications(0).mapNotNull { app ->
                runCatching {
                    val label = app.loadLabel(pm).toString().filterNot(Char::isISOControl).take(80)
                    val requested = runCatching { pm.getPackageInfo(app.packageName,android.content.pm.PackageManager.GET_PERMISSIONS).requestedPermissions }.getOrNull()
                    NoticeApp(app.packageName,label.ifBlank { app.packageName },AdSignals.signals(app.packageName,requested))
                }.getOrNull()
            }.sortedWith(compareBy<NoticeApp> { it.pkg !in launcher }.thenBy { it.label.lowercase() }) }.getOrDefault(emptyList())
        }
    }
    val shown = remember(search,apps,tab,saved,switches) {
        val list = apps.orEmpty().filter { it.label.contains(search.trim(),true) || it.pkg.contains(search.trim(),true) }
        if (saleTab) return@remember list.sortedBy { app ->
            when {
                allowed(app) == true -> 0
                allowed(app) == false -> 4
                saved[app.pkg]?.saleRisk == AdNotice.Risk.DEFAULT_SALE -> 1
                saved[app.pkg]?.saleRisk == AdNotice.Risk.SALE -> 2
                saved[app.pkg]?.saleRisk == AdNotice.Risk.SALE_CHOICE -> 3
                else -> 5
            }
        }
        if (!ads || search.isNotBlank()) list else list.filter { app ->
            app.signals.isNotEmpty() || AdNotice.provider(app.pkg) != null || observed(app) != null ||
                (saved[app.pkg]?.takeUnless { it.previous }?.risk ?: AdNotice.Risk.UNKNOWN) >= AdNotice.Risk.ADS
        }.sortedWith(compareByDescending<NoticeApp> { observed(it) == true }
            .thenByDescending { saved[it.pkg]?.takeUnless { record -> record.previous }?.risk ?: AdNotice.Risk.UNKNOWN }
            .thenByDescending { AdNotice.provider(it.pkg) != null })
    }
    val duplicateLabels = remember(shown) { shown.groupingBy { it.label }.eachCount().filterValues { it > 1 }.keys }
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth(),verticalAlignment = Alignment.CenterVertically) {
            TextButton(back) { Text("Back") }
            Text(if (ads) "Ad privacy" else "App privacy notices",style = MaterialTheme.typography.titleLarge)
        }
        TabRow(selectedTabIndex=tab) {
            listOf("Data sales","Ad privacy","All apps").forEachIndexed { i,name ->
                Tab(selected=tab == i,onClick={
                    tab = i; selected=null; search=""; scope.launch { state.scrollToItem(0) }
                },text={ Text(name) })
            }
        }
        OutlinedTextField(search,{ search = it.take(100); selected = null; scope.launch { state.scrollToItem(0) } },
            Modifier.fillMaxWidth().padding(horizontal = 16.dp),singleLine=true,label = { Text("Search apps on this phone") })
        if (apps == null) LinearProgressIndicator(Modifier.fillMaxWidth())
        LazyColumn(state=state,contentPadding=PaddingValues(16.dp),verticalArrangement=Arrangement.spacedBy(10.dp)) {
            item {
                if (saleTab) {
                    AdPrivacyPanel(salesOnly = true, onCleared = { manual = emptyMap() })
                    Spacer(Modifier.height(10.dp))
                    Text("Ads and sharing alone do not establish a sale. A published default cannot confirm your choice.",
                        style=MaterialTheme.typography.bodySmall)
                    if (apps != null) {
                        val on = shown.count { allowed(it) == true }
                        val off = shown.count { allowed(it) == false }
                        val defaults = shown.count { saved[it.pkg]?.saleRisk == AdNotice.Risk.DEFAULT_SALE }
                        Text(raw(tr("Last seen on") + " · " + on + "    " + tr("Last seen off") + " · " + off +
                            "    " + tr("Unknown") + " · " + (shown.size - on - off)),style=MaterialTheme.typography.titleSmall)
                        Text(raw(tr("Published sale defaults") + " · " + defaults + "    " + tr("Visible apps") + " · " + shown.size),
                            style=MaterialTheme.typography.bodySmall)
                    }
                } else if (ads) {
                    AdPrivacyPanel(onCleared = { manual = emptyMap() })
                    Spacer(Modifier.height(14.dp))
                    Text(raw(app.vigil.security.i18n.tr("Apps to review") + " · " + shown.size),style=MaterialTheme.typography.titleMedium)
                    Text("Ad permissions and policy wording don’t reveal your personal settings.",style=MaterialTheme.typography.bodySmall)
                } else Text("Choose an app to check its privacy notice for sales, sharing and opt-outs. Only apps visible to ShieldLark appear here.",style=MaterialTheme.typography.bodyMedium)
                if (apps != null && shown.isEmpty()) Text("No matching apps visible")
            }
            items(shown,key={ it.pkg }) { app ->
                val open = selected == app.pkg
                Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(
                    containerColor = if (open) MaterialTheme.colorScheme.surfaceContainer else MaterialTheme.colorScheme.surface,
                )) {
                    TextButton({
                        selected = if (open) null else app.pkg
                        if (!open) scope.launch { state.scrollToItem(shown.indexOf(app)+1) }
                    },Modifier.fillMaxWidth()) {
                        var icon by remember(app.pkg) { mutableStateOf<ImageBitmap?>(null) }
                        LaunchedEffect(app.pkg) {
                            icon = withContext(Dispatchers.IO) { runCatching {
                                context.packageManager.getApplicationIcon(app.pkg).toBitmap(96,96).asImageBitmap()
                            }.getOrNull() }
                        }
                        icon?.let { Image(it,null,Modifier.size(40.dp)) }
                        Column(Modifier.weight(1f).padding(horizontal=10.dp)) {
                            Text(raw(app.label),style=MaterialTheme.typography.titleMedium,color=MaterialTheme.colorScheme.onSurface)
                            val record = saved[app.pkg]
                            val highlight = when (observed(app)) {
                                true -> "Personalized ads · last seen on"
                                false -> "Personalized ads · last seen off"
                                null -> if (record?.previous == true) "Notice unavailable" else record?.risk?.title
                            }
                            if (saleTab) {
                                val permission = allowed(app)
                                Text(saleSetting(permission), style=MaterialTheme.typography.titleSmall,
                                    color=if (permission == true) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                                NoticeSummary(record)
                            } else if (highlight != null) Text(highlight,style=MaterialTheme.typography.labelMedium)
                            else if (app.signals.isNotEmpty()) Text(raw(app.signals.joinToString(" · ") { tr(it) }),
                                style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.onSurfaceVariant)
                            if (open || search.isNotBlank() || app.label in duplicateLabels) Text(raw(app.pkg),style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Text(if (open) "Close" else "Review")
                    }
                    if ((ads || saleTab) && !open) {
                        val target = saved[app.pkg]?.takeUnless { it.previous }?.choice ?: AdNotice.provider(app.pkg)
                        if (target != null) {
                            TextButton(onClick = {
                                runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(target))) }
                                    .onFailure { selected = app.pkg }
                            }, modifier = Modifier.padding(horizontal=12.dp)) {
                                Text(raw(tr("Privacy choices") + " · " + Uri.parse(target).host.orEmpty()))
                            }
                        }
                    }
                    if (open) NoticeDetails(app, saved[app.pkg], saleTab) { result ->
                        manual = manual + (app.pkg to result)
                    }
                }
            }
        }
    }
}

@Composable
private fun NoticeDetails(app: NoticeApp, record: NoticeRecord?, summaryVisible: Boolean, checked: (NoticeRecord) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val paused by PrivacyActivity.paused.collectAsState()
    var findings by remember { mutableStateOf<Pair<NoticeRecord, List<AppNotice.Finding>>?>(null) }
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf("") }
    var expanded by remember { mutableStateOf(false) }
    var limit by remember { mutableIntStateOf(2) }
    fun open(url: String) {
        runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
            .onFailure { failure = "No app available to open the link." }
    }
    fun checkNotice() {
        if (busy || paused) return
        busy = true
        failure = ""
        expanded = false
        limit = 2
        findings = null
        scope.launch {
            try {
                val (result, hits) = withContext(Dispatchers.IO) {
                    val source = requireNotNull(AppNotice.find(app.pkg))
                    currentCoroutineContext().ensureActive()
                    val (rows, choice) = AppNotice.inspect(source)
                    val (risk, quote) = AdNotice.strongest(rows)
                    NoticeRecord(risk, System.currentTimeMillis(), source, quote, choice,
                        sale = AdNotice.sales(rows)?.first, revision = 1) to rows
                }
                if (!PrivacyActivity.paused.value) {
                    findings = result to hits
                    checked(result)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                checked(NoticeRecord(AdNotice.Risk.UNKNOWN, 0L, attempted = System.currentTimeMillis()))
                failure = "Couldn’t read this page. Review the official listing for the current notice."
            } finally {
                busy = false
            }
        }
    }
    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement=Arrangement.spacedBy(10.dp)) {
        Text("Published policy", style=MaterialTheme.typography.titleMedium)
        if (!summaryVisible) NoticeSummary(record)
        Text("A policy cannot confirm a sale or your current settings.",style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.onSurfaceVariant)
        if (paused) Text("Paused in Privacy activity")
        else {
            Text("This check may send this app’s ID to Google Play and visits the publisher’s notice. Sites see your IP. ShieldLark checks English and Spanish text on this phone.",
                style=MaterialTheme.typography.bodySmall)
            Button({ checkNotice() }, enabled = !busy) { Text("Check this notice") }
        }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (failure.isNotBlank()) Text(failure,color=MaterialTheme.colorScheme.error)
        NoticeAction(app.pkg, record?.takeUnless { it.previous }, ::open)
        if (app.pkg != ctx.packageName) {
            val launch = remember(app.pkg) { ctx.packageManager.getLaunchIntentForPackage(app.pkg) }
            if (launch != null) OutlinedButton({
                runCatching { ctx.startActivity(launch) }.onFailure { failure = "Could not open the selected app." }
            }) { Text(raw(tr("Open app") + " · " + app.label)) }
        }
        if (Edition.FULL && app.pkg != ctx.packageName) SwitchReview(app.pkg)
        else Text("Account setting unknown",style=MaterialTheme.typography.titleMedium)
        if (record != null && !record.previous && record.source.isNotBlank()) {
            HorizontalDivider()
            TextButton({ expanded = !expanded }) { Text(if (expanded) "Hide source" else "Show source") }
            if (expanded) {
                SelectionContainer { Text(raw(record.source),style=MaterialTheme.typography.bodySmall) }
                Text("Automated review covers up to 240,000 characters. A page may be incomplete or use different language. Check the full notice for exceptions.",style=MaterialTheme.typography.bodySmall)
                val hits = findings?.takeIf { it.first == record }?.second.orEmpty()
                if (hits.isEmpty() && record.passage.isNotBlank())
                    SelectionContainer { Text(raw(record.passage),style=MaterialTheme.typography.bodySmall) }
                hits.take(limit).forEach { hit ->
                    Text(hit.tag,style=MaterialTheme.typography.titleSmall,color=MaterialTheme.colorScheme.primary)
                    SelectionContainer { Text(raw(hit.wording),style=MaterialTheme.typography.bodyMedium) }
                }
                if (hits.size > limit) TextButton({ limit += 5 }) { Text("Show more passages") }
                TextButton({ open(record.source) }) { Text("Open source notice") }
            }
        }
        TextButton({ runCatching { AppNotice.play(app.pkg) }.onSuccess { open(it) }.onFailure { failure = "Store listing unavailable." } }) { Text("Open app listing") }
    }
}

@Composable
internal fun AppPrivacyDetails(pkg: String,label: String) {
    key(pkg) {
        val records by AdNoticeWatch.records.collectAsState()
        var manual by remember { mutableStateOf<NoticeRecord?>(null) }
        val automatic = records[pkg]
        val record = manual?.takeIf { it.attempted >= (automatic?.attempted ?: 0L) } ?: automatic
        NoticeDetails(NoticeApp(pkg,label), record, false) { manual = it }
    }
}

@Composable
private fun SwitchReview(pkg: String) {
    val ctx = LocalContext.current
    val paused by PrivacyActivity.paused.collectAsState()
    if (paused) { Text("Switch reviews paused in ShieldLark privacy activity"); return }
    val connected by VigilAccessibilityService.connected.collectAsState()
    val state by PrivacySwitches.session.collectAsState()
    val review = state?.takeIf { it.pkg == pkg }
    val checking = review != null && PrivacySwitches.active(pkg)
    var approve by remember(pkg) { mutableStateOf<PrivacySwitches.Session?>(null) }
    var confirm by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf(false) }
    Text(if (review?.values.isNullOrEmpty()) "Account setting unknown" else "Last visible switch states",style=MaterialTheme.typography.titleMedium)
    review?.values?.forEach { (name,on) ->
        Text(raw("$name · " + if (on) "ON" else "OFF"))
    }
    Text("Open Privacy within two minutes. Only recognized switch states are kept in memory. ON can mean opting out.",style=MaterialTheme.typography.bodySmall)
    if (checking) Text("Checking this app only")
    when (review?.result) {
        PrivacySwitches.Result.WAITING -> Text("Open the same privacy control in the selected app within two minutes. Only that switch can be turned off.")
        PrivacySwitches.Result.OFF -> Text("The switch was seen off. Save the change in the app if asked.")
        PrivacySwitches.Result.STILL_ON -> Text("The switch still appears on. Review it in the app.")
        PrivacySwitches.Result.UNCONFIRMED -> Text("Could not confirm a change. Check the switch again.")
        else -> Unit
    }
    if (connected && review != null && review.result != PrivacySwitches.Result.WAITING &&
        PrivacySwitches.target(review.values) != null) {
        val owner = androidx.lifecycle.compose.LocalLifecycleOwner.current
        var controlsEnabled by remember { mutableStateOf(app.vigil.security.agent.ControlStore.enabled(ctx)) }
        DisposableEffect(owner, ctx) {
            val observer = androidx.lifecycle.LifecycleEventObserver { _, event ->
                if (event == androidx.lifecycle.Lifecycle.Event.ON_RESUME)
                    controlsEnabled = app.vigil.security.agent.ControlStore.enabled(ctx)
            }
            owner.lifecycle.addObserver(observer)
            onDispose { owner.lifecycle.removeObserver(observer) }
        }
        if (!controlsEnabled && review.binding != null) {
            Text("Turn off the switch in the app yourself, or enable phone control for help.")
            var options by remember { mutableStateOf(false) }
            TextButton({
                options = !options
                controlsEnabled = app.vigil.security.agent.ControlStore.enabled(ctx)
            }) { Text(if (options) "Done" else "Phone control settings") }
            if (options) app.vigil.security.agent.ControlSetupCard()
        }
        if (controlsEnabled && review.binding != null)
            Button({ approve = review }) { Text("Turn off data sales") }
        else OutlinedButton({
            runCatching {
                val intent = requireNotNull(ctx.packageManager.getLaunchIntentForPackage(pkg))
                PrivacySwitches.start(pkg)
                ctx.startActivity(intent)
            }.onFailure { PrivacySwitches.clear(); problem = true }
        }) { Text("Open app to turn off manually") }
    }
    approve?.let { request ->
        AlertDialog(onDismissRequest = { approve = null },
            title = { Text("Turn off this switch?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(raw(pkg))
                    Text(raw(PrivacySwitches.target(request.values).orEmpty()))
                    Text("Return to this switch within two minutes. ShieldLark checks screen context locally to avoid sensitive pages, then uses Accessibility to tap this switch once if it is still on. Tap Stop to cancel. Save the change in the app if asked.")
                }
            },
            dismissButton = { TextButton({ approve = null }) { Text("Cancel") } },
            confirmButton = { TextButton({
                approve = null
                problem = false
                runCatching {
                    val intent = requireNotNull(ctx.packageManager.getLaunchIntentForPackage(pkg))
                    PrivacySwitches.start(pkg, request)
                    ctx.startActivity(intent)
                }.onFailure { PrivacySwitches.clear(); problem = true }
            }) { Text("Open and turn off") } })
    }
    if (!connected) {
        Text("Android Accessibility grants ShieldLark broad screen access. You can turn it off in Android settings.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton({ runCatching { ctx.startActivity(Intent(android.provider.Settings.ACTION_ACCESSIBILITY_SETTINGS)) }.onFailure { problem = true } }) { Text("Review accessibility settings") }
    } else if (!checking) {
        Button({ confirm = true }) { Text("Check visible switches") }
    }
    if (review != null) TextButton({ PrivacySwitches.clear() }) { Text("Stop and clear results") }
    if (problem) Text("Couldn’t open this app or its settings. No check started.")
    if (confirm) AlertDialog(onDismissRequest={ confirm=false },
        title={ Text("Check this app for two minutes?") },
        text={ Text("ShieldLark will open the selected app and use Accessibility to read visible switch labels and states there. It won’t change controls, take screenshots or upload results. This replaces any prior check. Recognized settings stay in memory for ten minutes after the check.") },
        dismissButton={ TextButton({ confirm=false }) { Text("Cancel") } },
        confirmButton={ TextButton({
            confirm=false
            problem=false
            runCatching {
                val intent = requireNotNull(ctx.packageManager.getLaunchIntentForPackage(pkg))
                PrivacySwitches.start(pkg)
                ctx.startActivity(intent)
            }.onFailure { PrivacySwitches.clear(); problem=true }
        }) { Text("Start and open app") } })
}
