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
import androidx.compose.runtime.saveable.rememberSaveable
import app.vigil.security.identity.PrivacySwitches
import app.vigil.security.edition.Edition
import app.vigil.security.overlay.VigilAccessibilityService
import kotlinx.coroutines.*

private data class NoticeApp(val pkg: String, val label: String, val signals: List<String> = emptyList())

@Composable
internal fun AppNoticeScreen(startAds: Boolean = false, back: () -> Unit) {
    var ads by rememberSaveable { mutableStateOf(startAds) }
    val saved by AdNoticeWatch.records.collectAsState()
    val switches by PrivacySwitches.session.collectAsState()
    fun observed(app: NoticeApp) = switches?.takeIf { it.pkg == app.pkg }?.let { AdSignals.observed(it.values) }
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
    val shown = remember(search,apps,ads,saved,switches) {
        val list = apps.orEmpty().filter { it.label.contains(search.trim(),true) || it.pkg.contains(search.trim(),true) }
        if (!ads || search.isNotBlank()) list else list.filter { app ->
            app.signals.isNotEmpty() || AdNotice.provider(app.pkg) != null || observed(app) != null ||
                (saved[app.pkg]?.risk ?: AdNotice.Risk.UNKNOWN) >= AdNotice.Risk.ADS
        }.sortedWith(compareByDescending<NoticeApp> { observed(it) == true }
            .thenByDescending { saved[it.pkg]?.risk ?: AdNotice.Risk.UNKNOWN }
            .thenByDescending { AdNotice.provider(it.pkg) != null })
    }
    val duplicateLabels = remember(shown) { shown.groupingBy { it.label }.eachCount().filterValues { it > 1 }.keys }
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth(),verticalAlignment = Alignment.CenterVertically) {
            TextButton(back) { Text("Back") }
            Text(if (ads) "Ad privacy" else "App privacy notices",style = MaterialTheme.typography.titleLarge)
        }
        TabRow(selectedTabIndex=if (ads) 0 else 1) {
            listOf("Ad privacy","All apps").forEachIndexed { i,name ->
                Tab(selected=ads == (i == 0),onClick={
                    ads = i == 0; selected=null; search=""; scope.launch { state.scrollToItem(0) }
                },text={ Text(name) })
            }
        }
        OutlinedTextField(search,{ search = it.take(100); selected = null; scope.launch { state.scrollToItem(0) } },
            Modifier.fillMaxWidth().padding(horizontal = 16.dp),singleLine=true,label = { Text("Search apps on this phone") })
        if (apps == null) LinearProgressIndicator(Modifier.fillMaxWidth())
        LazyColumn(state=state,contentPadding=PaddingValues(16.dp),verticalArrangement=Arrangement.spacedBy(10.dp)) {
            item {
                if (ads) {
                    AdPrivacyPanel()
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
                                null -> if (record?.unavailable == true) "Notice unavailable" else record?.risk?.title
                            }
                            if (highlight != null) Text(highlight,style=MaterialTheme.typography.labelMedium)
                            else if (app.signals.isNotEmpty()) Text(raw(app.signals.joinToString(" · ") { tr(it) }),
                                style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.onSurfaceVariant)
                            if (open || search.isNotBlank() || app.label in duplicateLabels) Text(raw(app.pkg),style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Text(if (open) "Close" else "Review")
                    }
                    if (ads && !open) {
                        val target = AdNotice.provider(app.pkg) ?: saved[app.pkg]?.takeUnless { it.unavailable }?.choice
                        if (target != null) {
                            TextButton(onClick = {
                                runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(target))) }
                                    .onFailure { selected = app.pkg }
                            }, modifier = Modifier.padding(horizontal=12.dp)) {
                                Text(raw(tr("Privacy choices") + " · " + Uri.parse(target).host.orEmpty()))
                            }
                        }
                    }
                    if (open) NoticeDetails(app)
                }
            }
        }
    }
}

@Composable
private fun NoticeDetails(app: NoticeApp) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val carrier = app.pkg == AppNotice.TLIFE
    val records by AdNoticeWatch.records.collectAsState()
    var choice by remember(app.pkg) { mutableStateOf<String?>(null) }
    var link by remember(app.pkg) { mutableStateOf(AppNotice.knownPolicy(app.pkg)) }
    var findings by remember { mutableStateOf<List<AppNotice.Finding>?>(null) }
    var origin by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf("") }

    var limit by remember { mutableIntStateOf(2) }
    fun open(url: String) {
        runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW,Uri.parse(url))) }
            .onFailure { failure = "No app available to open the link." }
    }
    fun check(source: String?) {
        busy = true
        failure = ""
        findings = null
        limit = 2
        scope.launch {
            try {
                if (source == null) {
                    link = withContext(Dispatchers.IO) { AppNotice.find(app.pkg) }
                    if (link == null) failure = "No secure notice link found. Review the official store listing."
                } else {
                    origin = source
                    val result = withContext(Dispatchers.IO) { AppNotice.inspect(source) }
                    findings = result.first
                    choice = result.second
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { failure = "Couldn’t read this page. Review the official listing for the current notice." }
            finally { busy = false }
        }
    }
    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement=Arrangement.spacedBy(10.dp)) {
        NoticeAction(app.pkg, records[app.pkg], choice, ::open)
        if (Edition.FULL && app.pkg != ctx.packageName) SwitchReview(app.pkg)
        else Text("Account setting unknown",style=MaterialTheme.typography.titleMedium)
        HorizontalDivider()
        Text("Published policy",style=MaterialTheme.typography.titleMedium)
        Text("A policy cannot confirm a sale or your current settings.",style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.onSurfaceVariant)
        if (carrier) {
            Text("T-Mobile · sale and sharing controls",style=MaterialTheme.typography.titleMedium)
            Text("Additional advertising and sharing preferences may be separate.")
            TextButton({ open(AppNotice.TMOBILE) }) { Text("View T-Mobile’s opt-out instructions") }
        }
        if (link == null) {
            Text("Finding a notice sends only this app’s package ID to Google Play. Google also sees your IP address.",style=MaterialTheme.typography.bodySmall)
            Button({ check(null) },enabled = !busy) { Text("Find notice on Google Play") }
        }
        link?.let { url ->
            SelectionContainer { Text(raw(url),style = MaterialTheme.typography.bodySmall) }
            Text("Reading the notice contacts this site and reveals your IP address. ShieldLark checks the English text on this phone.",style=MaterialTheme.typography.bodySmall)
            Button({ check(url) }, enabled = !busy) { Text("Read and check notice") }
            if (carrier) OutlinedButton({ check(AppNotice.TMOBILE) },enabled = !busy) { Text("Check T-Mobile’s sharing guidance") }
        }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (failure.isNotBlank()) Text(failure,color=MaterialTheme.colorScheme.error)
        findings?.let { hits ->
            Text(if (hits.isEmpty()) "No clear wording found" else "What the notice says",style=MaterialTheme.typography.titleMedium)
            Text(raw(origin),style=MaterialTheme.typography.bodySmall)
            Text("Automated review covers up to 240,000 characters. A page may be incomplete or use different language. Check the full notice for exceptions.",style=MaterialTheme.typography.bodySmall)
            hits.take(limit).forEach { hit ->
                HorizontalDivider()
                Text(hit.tag,style=MaterialTheme.typography.titleSmall,color=MaterialTheme.colorScheme.primary)
                SelectionContainer { Text(raw(hit.wording),style=MaterialTheme.typography.bodyMedium) }
            }
            if (hits.size > limit) TextButton({ limit += 5 }) { Text("Show more passages") }
        }
        TextButton({ runCatching { AppNotice.play(app.pkg) }.onSuccess { open(it) }.onFailure { failure = "Store listing unavailable." } }) { Text("Open app listing") }
    }
}

@Composable
internal fun AppPrivacyDetails(pkg: String,label: String) {
    key(pkg) { NoticeDetails(NoticeApp(pkg,label)) }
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
    var confirm by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf(false) }
    Text(if (review?.values.isNullOrEmpty()) "Account setting unknown" else "Last visible switch states",style=MaterialTheme.typography.titleMedium)
    review?.values?.forEach { (name,on) ->
        Text(raw("$name · " + if (on) "ON" else "OFF"))
    }
    Text("Open Privacy in the selected app within two minutes. ShieldLark reads supported visible switches only. ON can mean opting out.",style=MaterialTheme.typography.bodySmall)
    if (checking) Text("Checking this app only")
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
