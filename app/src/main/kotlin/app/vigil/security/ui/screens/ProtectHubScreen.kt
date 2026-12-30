package app.vigil.security.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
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
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.ui.go
import app.vigil.security.ui.theme.Amber
import app.vigil.security.ui.theme.Mint
import app.vigil.security.vault.VaultStore
import app.vigil.security.vpnguard.VigilVpnService
import app.vigil.security.vpnguard.VpnState
import app.vigil.security.ui.asHeading

// ============================================================================
// ProtectHubScreen — Protection Hub
// ============================================================================

private data class FeatureItem(
    val icon: ImageVector,
    val title: String,
    val description: String,
    val route: String,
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
    val health = remember(tick, vpnState, voice.active, location, cell) { app.vigil.security.core.FeatureHealth.snapshot(ctx) }
    val layerIds = setOf("call_screening", "sms_screening", "notif_screening", "overlay", "vpn", "vault")
    val layers = health.filter { it.id in layerIds }.map { it.name to (it.state == app.vigil.security.core.FeatureHealth.State.ACTIVE) }
    val activeCount = layers.count { it.second }
    val inactive = layers.filter { !it.second }.map { it.first }

    val healthByRoute = remember(health) { health.groupBy { it.route } }
    val groups = protectionCenters.map { center ->
        FeatureGroup(center.title, Icons.Outlined.Shield, center.tools.map { (label, route) ->
            val h = app.vigil.security.core.FeatureHealth.routeStatus(healthByRoute[route].orEmpty())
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
                "payment" -> Icons.Outlined.CreditCard
                "assistant" -> Icons.Outlined.AutoAwesome
                "vault_manager", "applock" -> Icons.Outlined.Lock
                "family", "family_location", "map", "tracker_map" -> Icons.Outlined.LocationOn
                "sos" -> Icons.Outlined.Sos
                "deepfake" -> Icons.Outlined.GraphicEq
                "deepfake_shield" -> Icons.Outlined.Image
                "settings", "more" -> Icons.Outlined.Settings
                "incidents", "evidence", "filescan" -> Icons.Outlined.Folder
                "threat_radar", "iot" -> Icons.Outlined.Radar
                else -> Icons.Outlined.Shield
            }
            FeatureItem(glyph, label, "$status · $detail", route)
        })
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = { Box(Modifier.padding(start=16.dp,end=8.dp)) { app.vigil.security.ui.BrandMark() } },
                title = {
                    Text(
                        "Protection Hub", modifier = Modifier.asHeading(),
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                    )
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = Color.Transparent,
                ),
            )
        },
    ) { pad ->
        LazyColumn(
            Modifier
                .fillMaxSize()
                .padding(pad),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp),
        ) {
            // Summary strip
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = (if (inactive.isEmpty()) Mint else Amber).copy(alpha = 0.10f),
                    tonalElevation = 0.dp,
                    onClick = { if (inactive.isNotEmpty()) nav.go("more") },
                ) {
                    Row(
                        Modifier.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(Icons.Outlined.Shield, null, tint = if (inactive.isEmpty()) Mint else Amber, modifier = Modifier.size(28.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                "$activeCount of ${layers.size} protection layers active",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                if (inactive.isEmpty()) "All six listed protection layers are active"
                                else "Needs attention: ${inactive.joinToString(", ")} — tap to fix",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }

            // Feature groups
            groups.forEach { group ->
                item {
                    ProtectionGroupSection(group = group, nav = nav)
                }
            }

            // Bottom spacer
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun ProtectionGroupSection(
    group: FeatureGroup,
    nav: NavHostController,
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        // Group header
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.padding(bottom = 8.dp, start = 4.dp),
        ) {
            Icon(
                group.icon,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
                tint = MaterialTheme.colorScheme.primary,
            )
            Text(
                group.title,
                modifier = Modifier.asHeading(),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
        }

        // Feature cards
        group.items.forEach { item ->
            ProtectionFeatureCard(item = item) {
                nav.go(item.route)
            }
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
            containerColor = MaterialTheme.colorScheme.surfaceVariant,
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
                Text(
                    (item.feature?.let { planPrefix(it) } ?: "") + item.description,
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
