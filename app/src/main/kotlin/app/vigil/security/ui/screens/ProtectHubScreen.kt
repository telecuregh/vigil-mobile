package app.vigil.security.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavHostController
import app.vigil.security.core.Prefs
import app.vigil.security.license.Licensing
import app.vigil.security.license.PlanCatalog
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.ui.go
import app.vigil.security.ui.theme.Amber
import app.vigil.security.ui.theme.Mint
import app.vigil.security.vault.VaultStore
import app.vigil.security.vpnguard.VigilVpnService
import app.vigil.security.vpnguard.VpnState
import app.vigil.security.ui.asHeading
import app.vigil.security.i18n.tr
import androidx.compose.runtime.saveable.rememberSaveable

// ============================================================================
// ProtectHubScreen — Protection Hub
// ============================================================================

private data class FeatureItem(
    val icon: ImageVector,
    val title: String,
    val description: String,
    val route: String,
    val status: String,
    val review: Boolean,
    val tint: Color = Color.Unspecified,
    /** Premium feature behind this card (null = free). Shown as a badge when the licence does not cover it. */
    val feature: Licensing.Feature? = null,
)

private data class FeatureGroup(
    val title: String,
    val icon: ImageVector,
    val items: List<FeatureItem>,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProtectHubScreen(nav: NavHostController) {
    val ctx = LocalContext.current
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }
    val vpnState by VigilVpnService.connectionState.collectAsState()
    val voice by app.vigil.security.deepfake.CallAudioService.state.collectAsState()
    val location = if (app.vigil.security.edition.Edition.FULL) app.vigil.security.family.FamilyLocationService.running.collectAsState().value else false
    val cell by app.vigil.security.radar.CellGuard.running.collectAsState()
    val license by Licensing.current.collectAsState()
    val paused by app.vigil.security.identity.PrivacyActivity.paused.collectAsState()
    val listener by app.vigil.security.screening.VigilNotificationListener.connectionState.collectAsState()
    val accessibility by app.vigil.security.overlay.VigilAccessibilityService.connected.collectAsState()
    val guard by app.vigil.security.vpnguard.LocalVpnService.status.collectAsState()
    val motion by app.vigil.security.motion.MotionWatchService.state.collectAsState()
    val knowledge by app.vigil.security.knowledge.KnowledgeHub.status.collectAsState()
    val intel by app.vigil.security.threatintel.ThreatIntelEngine.revision.collectAsState()
    val watch by app.vigil.security.files.AppWatch.status.collectAsState()
    val attacks by app.vigil.security.incident.IncidentCorrelationEngine.active.collectAsState()
    val home by app.vigil.security.iot.HomeGuardian.status.collectAsState()
    val tier = Licensing.tier
    val health = remember(tier, home, tick, vpnState, voice.active, location, cell, listener, accessibility,
        license, paused, guard.state, motion, knowledge, intel, watch, attacks.size) { app.vigil.security.core.FeatureHealth.snapshot(ctx) }
    val layerIds = setOf("call_screening", "sms_screening", "notif_screening", "overlay", "vpn", "vault")
    val layers = health.filter { it.id in layerIds && it.state != app.vigil.security.core.FeatureHealth.State.REQUIRES_LICENSE }.map { it.name to (it.state == app.vigil.security.core.FeatureHealth.State.ACTIVE) }
    val activeCount = layers.count { it.second }

    val healthByRoute = remember(health) { health.groupBy { it.route } }
    val sections = rememberHubSections()
    var search by rememberSaveable { mutableStateOf("") }
    var needsReview by rememberSaveable { mutableStateOf(false) }
    var allTools by rememberSaveable { mutableStateOf(false) }
    val query = search.trim()
    val showAll = allTools || query.isNotEmpty() || needsReview
    val preferred = preferredHomeFocus()
    val everyday = remember(tier, preferred) { PlanCatalog.everyday(tier, app.vigil.security.edition.Edition.FULL, preferred) }
    val groups = protectionCenters.map { center ->
        FeatureGroup(center.title, Icons.Outlined.Shield, center.tools.map { (label, route) ->
            val states = healthByRoute[route].orEmpty()
            val visible = states.filter { it.state != app.vigil.security.core.FeatureHealth.State.REQUIRES_LICENSE }
            val h = app.vigil.security.core.FeatureHealth.routeStatus(visible.ifEmpty { states })
            val status = when (h?.state) {
                app.vigil.security.core.FeatureHealth.State.AVAILABLE -> "Available"
                app.vigil.security.core.FeatureHealth.State.ACTIVE -> "Active"
                app.vigil.security.core.FeatureHealth.State.MONITORING -> "Monitoring"
                app.vigil.security.core.FeatureHealth.State.WARNING -> "Warning"
                app.vigil.security.core.FeatureHealth.State.REQUIRES_PERMISSION -> "Needs permission"
                app.vigil.security.core.FeatureHealth.State.REQUIRES_LICENSE -> "Needs license"
                app.vigil.security.core.FeatureHealth.State.OFF -> "Off"
                app.vigil.security.core.FeatureHealth.State.BLOCKED -> "Blocked"
                app.vigil.security.core.FeatureHealth.State.UNAVAILABLE -> "Unavailable"
                app.vigil.security.core.FeatureHealth.State.NOT_VERIFIED -> "Not verified"
                null -> when (route) {
                    "deepfake_shield" -> "Media tools"
                    else -> "Open"
                }
            }
            val detail = h?.detail ?: if (route == "deepfake_shield")
                "Provenance and comparison; trained image detection may be limited" else label
            val glyph = when(route) {
                "callerid" -> Icons.Outlined.PersonSearch
                "screening" -> Icons.Outlined.Phone
                "links" -> Icons.Outlined.Link
                "email" -> Icons.Outlined.MailOutline
                "payment", "subscriptions" -> Icons.Outlined.CreditCard
                "brokers", "app_notices", "privacy_activity", "ad_privacy" -> Icons.Outlined.PrivacyTip
                "detective", "app_check" -> Icons.Outlined.Search
                "ai_gateway" -> Icons.Outlined.PrivacyTip
                "identity", "breach" -> Icons.Outlined.Fingerprint
                "live_traffic" -> Icons.Outlined.SwapVert
                "vpn" -> Icons.Outlined.VpnKey
                "assistant" -> Icons.Outlined.AutoAwesome
                "vault_manager", "applock" -> Icons.Outlined.Lock
                "family", "family_location", "map", "tracker_map" -> Icons.Outlined.LocationOn
                "sos" -> Icons.Outlined.Sos
                "deepfake" -> Icons.Outlined.GraphicEq
                "deepfake_shield" -> Icons.Outlined.Image
                "settings", "more" -> Icons.Outlined.Settings
                "incidents", "evidence", "filescan" -> Icons.Outlined.Folder
                "threat_radar" -> Icons.Outlined.Radar
                "iot" -> Icons.Outlined.Home
                else -> Icons.Outlined.Shield
            }
            val review = h?.state in setOf(app.vigil.security.core.FeatureHealth.State.WARNING,
                app.vigil.security.core.FeatureHealth.State.BLOCKED,
                app.vigil.security.core.FeatureHealth.State.REQUIRES_PERMISSION)
            val summary = when(route) {
                "iot" -> "IoT scanner, Wi-Fi changes and device updates"
                "ai_gateway" -> "Identity, AI access and recent decisions"
                "payment" -> "Check a request, compare accounts or record a callback"
                "identity" -> "Review email breaches and public profile clues"
                "vault_manager" -> "Credentials, documents, warranties and claims"
                else -> detail.takeUnless { it == label }.orEmpty()
            }
            FeatureItem(glyph, label, summary, route, status, review, if (review) Amber else Color.Unspecified)
        })
    }

    val seen = mutableSetOf<String>()
    val filtered = groups.mapNotNull { group ->
        val groupMatch = tr(group.title).contains(query, true)
        val shown = group.items.filter { item ->
            (showAll || item.route in everyday) && (!needsReview || item.review) && (groupMatch || tr(item.title).contains(query,true) ||
                tr(item.description).contains(query,true) || tr(item.status).contains(query,true) ||
                item.title.contains(query,true) || item.description.contains(query,true)) && seen.add(item.route)
        }
        if (shown.isEmpty()) null else group.copy(items = shown)
    }
    val focused = sections.title?.let { name -> filtered.firstOrNull { it.title == name } }
    // Never leave the user on an empty page if an edition changes its available groups.
    LaunchedEffect(sections.title, focused == null) {
        if (!sections.atMenu && focused == null) sections.close()
    }
    Scaffold(
        topBar = { HubTopBar(sections, "Protect") },
    ) { pad ->
        HubList(
            sections,
            Modifier
                .fillMaxSize()
                .padding(pad),
            contentPadding = PaddingValues(horizontal = 18.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (focused != null) {
                items(focused.items.distinctBy { it.route }, key = { it.route }) { item ->
                    ProtectionFeatureCard(item) { nav.go(item.route) }
                }
                return@HubList
            }
            item(key = "controls") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (query.isEmpty() && !needsReview) {
                        TabRow(selectedTabIndex = if (allTools) 1 else 0) {
                            Tab(selected = !allTools, onClick = { allTools = false }, text = { Text("Everyday") })
                            Tab(selected = allTools, onClick = { allTools = true }, text = { Text("All tools") })
                        }
                    }
                    OutlinedTextField(search, { search = it.take(100) }, Modifier.fillMaxWidth(),
                        singleLine = true, shape = MaterialTheme.shapes.medium,
                        label = { Text("Search protections") },
                        leadingIcon = { Icon(Icons.Outlined.Search, null) },
                        trailingIcon = { if (search.isNotEmpty()) IconButton({ search = "" }) { Icon(Icons.Outlined.Close, "Clear search") } })
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        FilterChip(needsReview, onClick = { needsReview = !needsReview }, label = { Text("Needs attention") },
                            leadingIcon = { if (needsReview) Icon(Icons.Filled.Check,null) })
                        if (layers.isNotEmpty()) Text("$activeCount of ${layers.size} layers active", Modifier.weight(1f), style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            if (filtered.isEmpty()) item {
                app.vigil.security.ui.SectionCard(if (query.isEmpty()) "No matching issues" else "No matching tools") {
                    Text("Try another term or show all protections.")
                    OutlinedButton({ search = ""; needsReview = false; allTools = true }) { Text("Show all") }
                }
            }
            items(filtered, key = { it.title }) { group ->
                ProtectionGroupSection(group, nav, query.isNotEmpty() || needsReview) { sections.open(group.title) }
            }

            // Bottom spacer
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun ProtectionGroupSection(group: FeatureGroup, nav: NavHostController, showMatches: Boolean, open: () -> Unit) {
    val count = group.items.count { it.review }
    val c = MaterialTheme.colorScheme
    val badge = when (group.title) {
        "AI Shield" -> Icons.Outlined.AutoAwesome
        "Identity Shield" -> Icons.Outlined.Fingerprint
        "Internet Shield" -> Icons.Outlined.Language
        "Family Shield" -> Icons.Outlined.Groups
        "Ask ShieldLark" -> Icons.Outlined.ChatBubbleOutline
        "Operations Center" -> Icons.Outlined.Folder
        "Advanced Protection" -> Icons.Outlined.Radar
        else -> Icons.Outlined.Shield
    }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        @Composable fun Header() {
            Row(Modifier.fillMaxWidth().padding(14.dp), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Icon(badge, null, tint = c.primary)
                Column(Modifier.weight(1f)) {
                    Text(group.title, Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                    Text(if (count > 0) "Needs attention · $count" else if (showMatches) "Tools · ${group.items.size}"
                        else group.items.take(2).joinToString(" · ") { tr(it.title) },
                        color = if (count > 0) Amber else c.onSurfaceVariant, style = MaterialTheme.typography.labelMedium)
                }
                Icon(Icons.Filled.ChevronRight, null)
            }
        }
        Surface(onClick = open, modifier = Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium,
            color = c.surface, border = androidx.compose.foundation.BorderStroke(1.dp, c.outlineVariant)) { Header() }
        if (showMatches) group.items.forEach { item ->
            ProtectionFeatureCard(item) { nav.go(item.route) }
        }
    }
}

@Composable
private fun ProtectionFeatureCard(
    item: FeatureItem,
    onClick: () -> Unit,
) {
    val tint = if (item.tint == Color.Unspecified) MaterialTheme.colorScheme.primary else item.tint

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        shape = RoundedCornerShape(17.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        onClick = onClick,
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surface,
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
    ) {
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            // Icon badge
            Box(
                Modifier
                    .size(42.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(tint.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    item.icon,
                    contentDescription = null,
                    modifier = Modifier.size(22.dp),
                    tint = tint,
                )
            }

            Spacer(Modifier.width(14.dp))

            Column(Modifier.weight(1f)) {
                Text(
                    item.title,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                )
                if (item.status != "Open") Text(item.status, style = MaterialTheme.typography.labelMedium,
                    color = if (item.review) Amber else MaterialTheme.colorScheme.onSurfaceVariant)
                if (item.description.isNotEmpty()) Text(
                    item.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Icon(
                Icons.Filled.ChevronRight,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
