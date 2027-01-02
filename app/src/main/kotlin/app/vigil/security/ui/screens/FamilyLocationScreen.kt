@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.Manifest
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.ui.graphics.toArgb
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import android.content.Context
import app.vigil.security.core.Prefs
import app.vigil.security.family.*
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.widget.Toast
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import app.vigil.security.family.FamilySync
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.*
import kotlin.math.roundToInt
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.spoken
import app.vigil.security.ui.announced
import app.vigil.security.ui.decorative
import app.vigil.security.ui.theme.onFill

// ── Main screen ─────────────────────────────────────────────────────────────────

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FamilyLocationScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()

    val members by FamilyLocationStore.members.collectAsState()
    val geofences by FamilyLocationStore.geofences.collectAsState()
    val isSharing by FamilyLocationService.running.collectAsState()
    // Keep other family members' positions fresh while this screen is open.
    LaunchedEffect(Unit) {
        while (true) {
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { app.vigil.security.family.FamilySync.pull(ctx, force = true) }
            kotlinx.coroutines.delay(30_000)
        }
    }
    val lastLoc by FamilyLocationService.lastLocation.collectAsState()
    val sosState by FamilySosManager.state.collectAsState()
    val sosCountdown by FamilySosManager.countdownSeconds.collectAsState()
    val geofenceEvents by GeofenceManager.recentEvents.collectAsState()
    val tick by FamilyLocationStore.locationTick.collectAsState()
    val syncStatus by FamilyLocationService.syncStatus.collectAsState()
    val svcError by FamilyLocationService.lastError.collectAsState()
    val sosResult by FamilySosManager.lastResult.collectAsState()

    var selectedTab by remember { mutableIntStateOf(0) }
    var showAddMember by remember { mutableStateOf(false) }
    var showAddGeofence by remember { mutableStateOf(false) }
    var selectedMember by remember { mutableStateOf<FamilyMember?>(null) }
    var showSosSettings by remember { mutableStateOf(false) }
    var showShareExplain by remember { mutableStateOf(false) }
    var showBgAsk by remember { mutableStateOf(false) }
    var permDenied by remember { mutableStateOf(false) }

    // Latest known fix per member, queried off the main thread and refreshed on every stored fix.
    val latest by produceState(emptyMap<String, LocationPoint>(), members, tick) {
        value = withContext(Dispatchers.IO) {
            members.mapNotNull { m -> FamilyLocationStore.getLatestLocation(m.id)?.let { m.id to it } }.toMap()
        }
    }

    fun granted(perm: String) = ContextCompat.checkSelfPermission(ctx, perm) == PackageManager.PERMISSION_GRANTED

    fun beginSharing() {
        FamilyLocationStore.ensureSelf(name = Prefs.familyDisplayName.ifBlank { "Me" }, phone = Prefs.ownNumber)
        if (FamilyLocationService.start(ctx)) {
            permDenied = false
            if (Build.VERSION.SDK_INT >= 29 && !granted(Manifest.permission.ACCESS_BACKGROUND_LOCATION)) showBgAsk = true
        }
    }

    val bgLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { /* sharing already runs; this only lets it survive restarts */ }

    // Permission launcher: foreground location is required; notifications (Android 13+) are requested so the
    // "sharing is on" notice and alerts are visible.
    val locPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { perms ->
        val fine = perms[Manifest.permission.ACCESS_FINE_LOCATION] == true || granted(Manifest.permission.ACCESS_FINE_LOCATION)
        val coarse = perms[Manifest.permission.ACCESS_COARSE_LOCATION] == true || granted(Manifest.permission.ACCESS_COARSE_LOCATION)
        if (fine || coarse) beginSharing() else permDenied = true
    }

    fun requestPermissionsAndStart() {
        val list = mutableListOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
        if (Build.VERSION.SDK_INT >= 33) list += Manifest.permission.POST_NOTIFICATIONS
        locPermLauncher.launch(list.toTypedArray())
    }

    // One switch for the whole app: the saved preference and the running service must agree.
    LaunchedEffect(Unit) {
        if (Prefs.familyLocationSharing && !FamilyLocationService.running.value && FamilyLocationService.hasLocationPermission(ctx)) {
            FamilyLocationStore.ensureSelf(phone = Prefs.ownNumber)
            FamilyLocationService.start(ctx)
        }
    }

    val toggleSharing: () -> Unit = {
        if (isSharing) FamilyLocationService.stop(ctx) else showShareExplain = true
    }

    Column(modifier = Modifier.fillMaxSize()) {
        // ── SOS Banner ──────────────────────────────────────────────────────────
        AnimatedVisibility(sosState != FamilySosManager.SosState.IDLE) {
            SosBanner(
                state = sosState,
                countdown = sosCountdown,
                onCancel = {
                    if (sosState == FamilySosManager.SosState.COUNTDOWN) FamilySosManager.cancelCountdown()
                    else FamilySosManager.deactivate(ctx)
                }
            )
        }

        // ── Honest status ───────────────────────────────────────────────────────
        val notes = listOfNotNull(
            if (permDenied) "Location permission was denied. Sharing cannot start without it." else null,
            svcError,
            if (isSharing || Prefs.familyLocationSharing) syncStatus else null,
            sosResult,
        )
        if (notes.isNotEmpty()) {
            Surface(color = MaterialTheme.colorScheme.surfaceVariant, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(horizontal = 12.dp, vertical = 6.dp)) {
                    notes.forEach { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    if (permDenied) TextButton(onClick = {
                        runCatching { ctx.startActivity(Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", ctx.packageName, null))) }
                    }) { Text("Open app settings") }
                }
            }
        }

        // ── Tabs ────────────────────────────────────────────────────────────────
        ScrollableTabRow(edgePadding = 0.dp, selectedTabIndex = selectedTab) {
            Tab(selected = selectedTab == 0, onClick = { selectedTab = 0 },
                text = { Text("Map") }, icon = { Icon(Icons.Filled.Map, null) })
            Tab(selected = selectedTab == 1, onClick = { selectedTab = 1 },
                text = { Text("Family") }, icon = { Icon(Icons.Filled.People, null) })
            Tab(selected = selectedTab == 2, onClick = { selectedTab = 2 },
                text = { Text("Zones") }, icon = { Icon(Icons.Filled.Shield, null) })
            Tab(selected = selectedTab == 3, onClick = { selectedTab = 3 },
                text = { Text("Activity") }, icon = { Icon(Icons.Filled.History, null) })
        }

        when (selectedTab) {
            0 -> MapTab(
                members = members,
                geofences = geofences,
                latest = latest,
                isSharing = isSharing,
                onToggleSharing = toggleSharing,
                onSos = { FamilySosManager.startCountdown(ctx) },
                onMemberClick = { selectedMember = it; selectedTab = 1 }
            )
            1 -> FamilyTab(
                members = members,
                latest = latest,
                isSharing = isSharing,
                onToggleSharing = toggleSharing,
                onAddMember = { showAddMember = true },
                onRemoveMember = { if (!it.isSelf) FamilyLocationStore.removeMember(it.id) },
                onMemberClick = { selectedMember = it },
                selectedMember = selectedMember,
                onDismissDetail = { selectedMember = null },
                onSosSettings = { showSosSettings = true },
                sosState = sosState,
                onSos = { FamilySosManager.startCountdown(ctx) },
            )
            2 -> GeofenceTab(
                geofences = geofences,
                members = members,
                onAdd = { showAddGeofence = true },
                onRemove = { g -> FamilyLocationStore.removeGeofence(g.id) },
                onToggle = { g, enabled ->
                    FamilyLocationStore.updateGeofence(g.copy(enabled = enabled))
                },
            )
            3 -> ActivityTab(events = geofenceEvents, members = members, geofences = geofences)
        }
    }

    // ── Dialogs ─────────────────────────────────────────────────────────────────
    if (showAddMember) {
        AddMemberDialog(onDismiss = { showAddMember = false }, onAdd = { name, phone, consent ->
            FamilyLocationStore.addMember(FamilyMember(name = name, phone = phone, sharingConsent = consent))
            showAddMember = false
        })
    }
    if (showAddGeofence) {
        AddGeofenceDialog(
            onDismiss = { showAddGeofence = false },
            onAdd = { name, lat, lng, radius, icon ->
                val g = Geofence(name = name, latitude = lat, longitude = lng, radiusMeters = radius, icon = icon)
                FamilyLocationStore.addGeofence(g)
                showAddGeofence = false
            }
        )
    }
    if (showSosSettings) {
        SosSettingsDialog(onDismiss = { showSosSettings = false })
    }
    if (showShareExplain) {
        var shareName by remember { mutableStateOf(Prefs.familyDisplayName) }
        var sharePhone by remember { mutableStateOf(Prefs.ownNumber) }
        AlertDialog(
            onDismissRequest = { showShareExplain = false },
            title = { Text("Share my location?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(shareName, { shareName = it.take(40) }, label = { Text("Your name for family") },
                        placeholder = { Text("e.g. Mom, Dad, Sarah") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(sharePhone, { sharePhone = it.filter { c -> c.isDigit() || c in "+-() " }.take(24) }, label = { Text("Your phone number (optional)") },
                        singleLine = true, keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(keyboardType = androidx.compose.ui.text.input.KeyboardType.Phone),
                        modifier = Modifier.fillMaxWidth())
                    Text(
                        if (Prefs.orgToken.isNotBlank()) "Your family will see you by this name on their map, where you are, and can open your live location. You can stop at any time; a notification shows while sharing is on."
                        else "This phone isn't connected to a ShieldLark family yet, so your position stays on this phone. Join or create a family in Family to share with them.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            },
            confirmButton = { TextButton(enabled = shareName.isNotBlank(), onClick = {
                Prefs.familyDisplayName = shareName.trim()
                Prefs.ownNumber = sharePhone.trim()
                FamilyLocationStore.getSelf()?.let { FamilyLocationStore.updateMember(it.copy(name = shareName.trim())) }
                Thread { app.vigil.security.family.FamilySync.syncProfile() }.start()
                showShareExplain = false; requestPermissionsAndStart()
            }) { Text("Start sharing") } },
            dismissButton = { TextButton(onClick = { showShareExplain = false }) { Text("Cancel") } }
        )
    }
    if (showBgAsk) {
        AlertDialog(
            onDismissRequest = { showBgAsk = false },
            title = { Text("Keep sharing in the background?") },
            text = { Text("Sharing is running now. To let it recover after Android restarts it while ShieldLark is closed, allow location access \"all the time\" on the next screen. Skip this if you only want sharing while ShieldLark is open.") },
            confirmButton = { TextButton(onClick = {
                showBgAsk = false
                runCatching { bgLauncher.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION) }
            }) { Text("Continue") } },
            dismissButton = { TextButton(onClick = { showBgAsk = false }) { Text("Not now") } }
        )
    }
}

// ── SOS Banner ──────────────────────────────────────────────────────────────────

@Composable
private fun SosBanner(
    state: FamilySosManager.SosState,
    countdown: Int,
    onCancel: () -> Unit,
) {
    val locating by FamilyLocationService.sosActive.collectAsState()
    Surface(
        color = if (state == FamilySosManager.SosState.COUNTDOWN) Color(0xFFB34700) else Color(0xFFC62828),   // a11y-ok: white text is 5:1 or more on both
        // Said once when SOS starts and once when it is active, not for every second of the countdown.
        modifier = Modifier.fillMaxWidth().announced(danger = true)
            .spoken(if (state == FamilySosManager.SosState.COUNTDOWN) "SOS is about to be sent. Use Cancel to stop it." else "SOS is active")
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Icons.Filled.Warning, null, tint = Color.White, modifier = Modifier.size(28.dp))
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    if (state == FamilySosManager.SosState.COUNTDOWN) "SOS in $countdown..."
                    else "SOS ACTIVE",
                    color = Color.White, fontWeight = FontWeight.Bold, fontSize = 16.sp
                )
                Text(
                    if (state == FamilySosManager.SosState.COUNTDOWN) "Tap Cancel to abort"
                    else if (locating) "Sharing location every 10 seconds" else "Your location is not being shared.",
                    color = Color.White, fontSize = 14.sp
                )
            }
            Button(
                onClick = onCancel,
                colors = ButtonDefaults.buttonColors(containerColor = Color.White)
            ) {
                Text(if (state == FamilySosManager.SosState.COUNTDOWN) "Cancel" else "Stop SOS",
                    color = Color(0xFFC62828), fontWeight = FontWeight.Bold)   // a11y-on: #FFFFFF
            }
        }
    }
}

// ── Map Tab ─────────────────────────────────────────────────────────────────────

@Composable
private fun MapTab(
    members: List<FamilyMember>,
    geofences: List<Geofence>,
    latest: Map<String, LocationPoint>,
    isSharing: Boolean,
    onToggleSharing: () -> Unit,
    onSos: () -> Unit,
    onMemberClick: (FamilyMember) -> Unit,
) {
    Box(modifier = Modifier.fillMaxSize()) {
        // Leaflet map via WebView
        LeafletMapView(
            members = members,
            geofences = geofences,
            latest = latest,
            modifier = Modifier.fillMaxSize(),
            showMe = true,
        )
        if (latest.isEmpty()) {
            Surface(
                modifier = Modifier.align(Alignment.Center).padding(32.dp),
                shape = RoundedCornerShape(12.dp), tonalElevation = 4.dp, shadowElevation = 4.dp
            ) {
                Text(
                    if (isSharing) "Waiting for the first GPS fix…" else "No location yet. Turn on sharing (location button) to see your position here.",
                    modifier = Modifier.padding(16.dp), textAlign = TextAlign.Center
                )
            }
        }

        // Floating controls
        Column(
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(16.dp),
            horizontalAlignment = Alignment.End,
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            // Share location toggle
            FloatingActionButton(
                onClick = onToggleSharing,
                containerColor = if (isSharing) MaterialTheme.colorScheme.primary
                    else MaterialTheme.colorScheme.surfaceVariant,
            ) {
                Icon(
                    if (isSharing) Icons.Filled.LocationOn else Icons.Outlined.LocationOff,
                    contentDescription = if (isSharing) "Stop sharing" else "Share location"
                )
            }

            // SOS button
            LargeFloatingActionButton(
                onClick = onSos,
                containerColor = Color(0xFFC62828),   // a11y-ok: white on this red is 5.6:1
                contentColor = Color.White,
            ) {
                Text("SOS", Modifier.padding(horizontal = 8.dp), fontWeight = FontWeight.Black, fontSize = 20.sp)
            }
        }

        // Member chips at top
        if (members.isNotEmpty()) {
            LazyRow(
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .padding(top = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(horizontal = 12.dp),
            ) {
                items(members) { member ->
                    MemberMapChip(member, latest[member.id], onClick = { onMemberClick(member) })
                }
            }
        }
    }
}

/**
 * Native map (osmdroid, OpenStreetMap tiles): no WebView, so it draws reliably everywhere, including inside dialogs.
 * Shows each sharing member as a colored circle with their initial (tap for name, time and battery) and geofences as circles.
 */
@Composable
private fun LeafletMapView(
    members: List<FamilyMember>,
    geofences: List<Geofence>,
    latest: Map<String, LocationPoint>,
    modifier: Modifier = Modifier,
    showMe: Boolean = false,
) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    remember {
        app.vigil.security.core.MapSetup.apply(ctx)
        true
    }
    var fitted by remember { mutableStateOf(false) }
    val bg = MaterialTheme.colorScheme.surfaceVariant.toArgb()
    val mapView = remember {
        org.osmdroid.views.MapView(ctx).apply {
            contentDescription = tr("Map. The same people are listed on the Family tab.")
            setTileSource(org.osmdroid.tileprovider.tilesource.TileSourceFactory.MAPNIK)
            setMultiTouchControls(true)
            zoomController.setVisibility(org.osmdroid.views.CustomZoomButtonsController.Visibility.SHOW_AND_FADEOUT)
            minZoomLevel = 3.0; maxZoomLevel = 19.0
            // Open where you are (the phone's last known spot), not on the whole US and then jump.
            val start = lastKnownPoint(ctx)
            controller.setZoom(if (start != null) 16.0 else 4.0)
            controller.setCenter(start ?: org.osmdroid.util.GeoPoint(39.5, -98.35))
            isTilesScaledToDpi = true
            quietLoading(bg)
        }
    }
    // "You are here": live blue dot with an accuracy circle from the phone's own GPS, updated every second.
    val hasLoc = androidx.core.content.ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.ACCESS_FINE_LOCATION) == android.content.pm.PackageManager.PERMISSION_GRANTED
    var following by remember { mutableStateOf(true) }
    val myOverlay = remember(showMe, hasLoc) {
        if (!showMe || !hasLoc) null else org.osmdroid.views.overlay.mylocation.MyLocationNewOverlay(
            org.osmdroid.views.overlay.mylocation.GpsMyLocationProvider(ctx).apply { locationUpdateMinTime = 1000; locationUpdateMinDistance = 0f; addLocationSource(android.location.LocationManager.NETWORK_PROVIDER) },
            mapView
        ).apply { isDrawAccuracyEnabled = true }
    }
    DisposableEffect(Unit) {
        mapView.onResume()
        onDispose { mapView.onPause(); mapView.onDetach() }
    }
    DisposableEffect(myOverlay) {
        myOverlay?.let { it.enableMyLocation(); if (following) it.enableFollowLocation(); it.runOnFirstFix { mapView.post { mapView.controller.setZoom(17.0); it.myLocation?.let { gp -> mapView.controller.setCenter(gp) } } } }
        onDispose { myOverlay?.disableMyLocation() }
    }
    Box(modifier) {
    AndroidView(
        factory = { mapView },
        update = { mv ->
            mv.overlays.clear()
            myOverlay?.let { mv.overlays += it }
            for (g in geofences.filter { it.enabled }) {
                mv.overlays += org.osmdroid.views.overlay.Polygon(mv).apply {
                    points = org.osmdroid.views.overlay.Polygon.pointsAsCircle(org.osmdroid.util.GeoPoint(g.latitude, g.longitude), g.radiusMeters.toDouble())
                    fillPaint.color = android.graphics.Color.argb(40, 79, 195, 247)
                    outlinePaint.color = android.graphics.Color.rgb(79, 195, 247); outlinePaint.strokeWidth = 4f
                    title = "📍 " + g.name
                }
            }
            val pts = ArrayList<org.osmdroid.util.GeoPoint>()
            for (m in members) {
                val loc = latest[m.id] ?: continue
                val gp = org.osmdroid.util.GeoPoint(loc.latitude, loc.longitude); pts += gp
                mv.overlays += org.osmdroid.views.overlay.Marker(mv).apply {
                    position = gp
                    setAnchor(org.osmdroid.views.overlay.Marker.ANCHOR_CENTER, org.osmdroid.views.overlay.Marker.ANCHOR_CENTER)
                    icon = memberDot(mv.context, m.name, (0xFF000000 or (m.avatarColor and 0xFFFFFF)).toInt())
                    title = m.name
                    snippet = formatAge(System.currentTimeMillis() - loc.timestamp) + if (loc.batteryPct >= 0) " · 🔋 ${loc.batteryPct}%" else ""
                }
            }
            if (!fitted && pts.isNotEmpty() && myOverlay == null) {
                mv.post {
                    if (pts.size == 1) { mv.controller.setZoom(16.0); mv.controller.setCenter(pts[0]) }
                    else mv.zoomToBoundingBox(org.osmdroid.util.BoundingBox.fromGeoPointsSafe(pts).increaseByScale(1.4f), false)
                }
                fitted = true
            } else if (pts.size == 1 && myOverlay == null) mv.controller.animateTo(pts[0])
            mv.invalidate()
        },
        modifier = Modifier.fillMaxSize()
    )
    if (myOverlay != null) {
        SmallFloatingActionButton(
            onClick = { following = true; myOverlay.enableFollowLocation(); myOverlay.myLocation?.let { mapView.controller.animateTo(it); mapView.controller.setZoom(17.0) } },
            modifier = Modifier.align(Alignment.BottomEnd).padding(12.dp)
        ) { Text("◎", fontSize = 20.sp) }
    }
    }
}

/** Colored circle with the member's initial, used as their map marker. */
private fun memberDot(ctx: android.content.Context, name: String, color: Int): android.graphics.drawable.Drawable {
    val d = ctx.resources.displayMetrics.density
    val size = (36 * d).toInt()
    val bmp = android.graphics.Bitmap.createBitmap(size, size, android.graphics.Bitmap.Config.ARGB_8888)
    val c = android.graphics.Canvas(bmp)
    val p = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG)
    p.color = android.graphics.Color.WHITE; c.drawCircle(size / 2f, size / 2f, size / 2f, p)
    p.color = color; c.drawCircle(size / 2f, size / 2f, size / 2f - 3 * d, p)
    p.color = android.graphics.Color.WHITE; p.textSize = 15 * d; p.textAlign = android.graphics.Paint.Align.CENTER; p.isFakeBoldText = true
    c.drawText((name.firstOrNull()?.uppercaseChar() ?: '?').toString(), size / 2f, size / 2f - (p.descent() + p.ascent()) / 2, p)
    return android.graphics.drawable.BitmapDrawable(ctx.resources, bmp)
}

private fun FamilyMember.batteryPct(loc: LocationPoint?): Int = loc?.batteryPct ?: -1

@Composable
private fun MemberMapChip(member: FamilyMember, loc: LocationPoint?, onClick: () -> Unit) {
    val bgColor = Color(member.avatarColor.toInt() or (0xFF shl 24).toInt())
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(20.dp),
        color = bgColor,
        shadowElevation = 4.dp,
    ) {
        val onChip = bgColor.onFill()
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                (member.name.firstOrNull()?.uppercase() ?: "?"),
                color = onChip, fontWeight = FontWeight.Bold, fontSize = 14.sp,
                modifier = Modifier
                    .decorative()
                    .sizeIn(minWidth = 24.dp, minHeight = 24.dp)
                    .clip(CircleShape)
                    .border(1.dp, onChip, CircleShape)
                    .wrapContentSize(Alignment.Center)
            )
            Spacer(Modifier.width(6.dp))
            Column {
                Text(raw(member.name), color = onChip, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                if (loc != null) {
                    val age = formatAge(System.currentTimeMillis() - loc.timestamp)
                    Text(age, color = onChip, fontSize = 12.sp)
                }
            }
            if (loc?.batteryPct in 1..100) {
                Spacer(Modifier.width(8.dp))
                Text("${loc!!.batteryPct}%", Modifier.spoken("Battery ${loc.batteryPct}%"), color = onChip, fontSize = 12.sp)
            }
        }
    }
}

// ── Family Tab ──────────────────────────────────────────────────────────────────

@Composable
private fun FamilyTab(
    members: List<FamilyMember>,
    latest: Map<String, LocationPoint>,
    isSharing: Boolean,
    onToggleSharing: () -> Unit,
    onAddMember: () -> Unit,
    onRemoveMember: (FamilyMember) -> Unit,
    onMemberClick: (FamilyMember) -> Unit,
    selectedMember: FamilyMember?,
    onDismissDetail: () -> Unit,
    onSosSettings: () -> Unit,
    sosState: FamilySosManager.SosState,
    onSos: () -> Unit,
) {
    val ctx = LocalContext.current

    if (selectedMember != null) {
        MemberDetailView(
            member = members.firstOrNull { it.id == selectedMember.id } ?: selectedMember,
            onBack = onDismissDetail,
            onRemove = { onRemoveMember(selectedMember); onDismissDetail() }
        )
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Sharing toggle
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = if (isSharing) MaterialTheme.colorScheme.primaryContainer
                    else MaterialTheme.colorScheme.surfaceVariant
                )
            ) {
                Row(
                    modifier = Modifier.toggleRow(isSharing) { onToggleSharing() }.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        if (isSharing) Icons.Filled.LocationOn else Icons.Outlined.LocationOff,
                        null,
                        tint = if (isSharing) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(32.dp)
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Share My Location", fontWeight = FontWeight.SemiBold)
                        Text(
                            if (isSharing) "Recording your location on this phone" + (if (Prefs.orgToken.isNotBlank()) " and sending it to your ShieldLark console" else " (local only)")
                            else "Location sharing is off",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(checked = isSharing, onCheckedChange = null)
                }
            }
        }

        // SOS quick action
        item {
            Card(
                onClick = {
                    if (sosState != FamilySosManager.SosState.COUNTDOWN) onSos()   // while an SOS is active, this texts again
                },
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = Color(0xFF1A1A2E), contentColor = Color.White)   // a11y-ok: dark panel with white text
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Surface(
                        shape = CircleShape,
                        color = Color(0xFFC62828),   // a11y-ok: white on this red is 5.6:1
                        modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp).decorative()
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Text("SOS", Modifier.padding(horizontal = 6.dp), color = Color.White, fontWeight = FontWeight.Black, fontSize = 14.sp)
                        }
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Emergency SOS", color = Color.White, fontWeight = FontWeight.SemiBold)
                        Text("Texts your chosen SOS contacts and consenting contacts you added here",
                            color = Color.White, fontSize = 14.sp)
                    }
                    IconButton(onClick = onSosSettings) {
                        Icon(Icons.Filled.Settings, "Emergency SOS settings", tint = Color.White)
                    }
                }
            }
        }

        // Members header
        item {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Family Members", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                TextButton(onClick = onAddMember) {
                    Icon(Icons.Filled.PersonAdd, null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Add")
                }
            }
        }

        if (members.isEmpty()) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(24.dp).fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(Icons.Outlined.PeopleOutline, null,
                            modifier = Modifier.size(48.dp),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(8.dp))
                        Text("No family members yet", fontWeight = FontWeight.SemiBold)
                        Text("Add family members to share locations and stay safe",
                            style = MaterialTheme.typography.bodySmall,
                            textAlign = TextAlign.Center,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(12.dp))
                        Button(onClick = onAddMember) {
                            Text("Add First Member")
                        }
                    }
                }
            }
        }

        item {
            Text(
                "Map sharing alone never adds an SOS recipient. Choose emergency contacts on the SOS screen.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        items(members, key = { it.id }) { member ->
            MemberCard(member, latest[member.id], onClick = { onMemberClick(member) })
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun MemberCard(member: FamilyMember, loc: LocationPoint?, onClick: () -> Unit) {
    val bgColor = Color(member.avatarColor.toInt() or (0xFF shl 24).toInt())

    Card(onClick = onClick, modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            // Avatar
            Surface(
                shape = CircleShape,
                color = bgColor,
                modifier = Modifier.size(48.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text((member.name.firstOrNull()?.uppercase() ?: "?"), Modifier.decorative(), color = bgColor.onFill(),
                        fontWeight = FontWeight.Bold, fontSize = 20.sp)
                }
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(raw(member.name), fontWeight = FontWeight.SemiBold)
                    if (member.isSelf) {
                        Spacer(Modifier.width(6.dp))
                        Surface(
                            shape = RoundedCornerShape(4.dp),
                            color = MaterialTheme.colorScheme.primaryContainer,
                        ) {
                            Text("You", modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                fontSize = 12.sp, color = MaterialTheme.colorScheme.onPrimaryContainer)
                        }
                    }
                }
                if (member.phone.isNotBlank()) Text("📞 ${member.phone}", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (loc != null) {
                    Text(
                        loc.address.ifBlank { "%.4f, %.4f".format(loc.latitude, loc.longitude) },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        val fresh = System.currentTimeMillis() - loc.timestamp < 120_000
                        if (fresh && !member.isSelf) Text("● Live  ", fontSize = 12.sp, color = Color(0xFF2E7D32).readable(), fontWeight = FontWeight.Bold)
                        Text(formatAge(System.currentTimeMillis() - loc.timestamp),
                            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (loc.batteryPct in 0..100) {
                            Spacer(Modifier.width(8.dp))
                            val batColor = when {
                                loc.batteryPct <= 15 -> Color(0xFFE53935).readable()
                                loc.batteryPct <= 30 -> Color(0xFFFF9800).readable()
                                else -> Color(0xFF4CAF50).readable()
                            }
                            Icon(
                                when {
                                    loc.isCharging -> Icons.Filled.BatteryChargingFull
                                    loc.batteryPct <= 15 -> Icons.Filled.BatteryAlert
                                    else -> Icons.Filled.BatteryFull
                                },
                                null, tint = batColor, modifier = Modifier.size(16.dp)
                            )
                            Text("${loc.batteryPct}%", Modifier.spoken("Battery ${loc.batteryPct}%"), fontSize = 12.sp, color = batColor)
                        }
                        if (loc.speed > 2f) { // > ~4.5 mph
                            Spacer(Modifier.width(8.dp))
                            Text(app.vigil.security.core.Units.speedMs(loc.speed.toDouble()), fontSize = 12.sp, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                } else {
                    Text(if (member.isSelf) "No location yet" else if (member.sharingConsent) "No position received (contact only)" else "Has not agreed to share",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            // Geofence badges
            val inside = GeofenceManager.geofencesContaining(member.id)
            if (inside.isNotEmpty()) {
                val fence = inside.first()
                val emoji = when (fence.icon) {
                    "home" -> "🏠"; "school" -> "🏫"; "work" -> "🏢"; "gym" -> "🏋️"; else -> "📍"
                }
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.secondaryContainer,
                ) {
                    Text("$emoji ${fence.name}",
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                        fontSize = 12.sp)
                }
            }
        }
    }
}

// ── Member Detail View ──────────────────────────────────────────────────────────

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MemberDetailView(
    member: FamilyMember,
    onBack: () -> Unit,
    onRemove: () -> Unit,
) {
    val ctx = LocalContext.current
    val tick by FamilyLocationStore.locationTick.collectAsState()
    val history by produceState(emptyList<LocationPoint>(), member.id, tick) {
        val since = System.currentTimeMillis() - 7 * 24 * 3600_000L
        value = withContext(Dispatchers.IO) { FamilyLocationStore.getLocationHistory(member.id, since) }
    }
    val latestLoc = history.lastOrNull()
    var confirmClear by remember { mutableStateOf(false) }

    Column(modifier = Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text(raw(member.name)) },
            navigationIcon = {
                IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") }
            },
            actions = {
                if (!member.isSelf) {
                    IconButton(onClick = onRemove) {
                        Icon(Icons.Filled.PersonRemove, "Remove", tint = Color(0xFFE53935).readable())
                    }
                }
            }
        )

        if (!member.isSelf && member.id.startsWith("dev-")) LiveMemberMap(member, latestLoc)
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Current location card
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text("Current Location", fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(8.dp))
                        if (latestLoc != null) {
                            Text(latestLoc.address.ifBlank { "%.5f, %.5f".format(latestLoc.latitude, latestLoc.longitude) })
                            Text("Updated ${formatAge(System.currentTimeMillis() - latestLoc.timestamp)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                            if (latestLoc.batteryPct in 0..100) {
                                Spacer(Modifier.height(4.dp))
                                Text("Battery: ${latestLoc.batteryPct}%${if (latestLoc.isCharging) " (charging)" else ""}",
                                    style = MaterialTheme.typography.bodySmall)
                            }
                        } else {
                            Text("No location data", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }

            // Consent
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    if (member.id.startsWith("dev-")) {
                        Text("Map contact only. Add their number in SOS if you want them to receive emergency texts.")
                        OutlinedButton({ app.vigil.security.ui.EventNav.request.value = "sos" }) { Text("SOS contacts") }
                    } else Row(Modifier.toggleRow(member.sharingConsent) { FamilyLocationStore.updateMember(member.copy(sharingConsent = it)) }.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(if (member.isSelf) "I agree to share my location" else "${member.name} agreed to be a contact", fontWeight = FontWeight.SemiBold)
                            Text(
                                if (member.isSelf) "Off means no fix is sent to the console, though it is still saved on this phone while sharing is on."
                                else "Only turn this on after ${member.name} has told you they agree. Members without consent do not receive SOS texts.",
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = member.sharingConsent, onCheckedChange = null)
                    }
                }
            }
            if (!member.isSelf) {
                item {
                    OutlinedButton(onClick = {
                        val body = "Hi ${member.name}, I'd like to share locations with you using ShieldLark. Reply if you agree."
                        runCatching {
                            ctx.startActivity(Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:${Uri.encode(member.phone)}")).putExtra("sms_body", body))
                        }.onFailure { Toast.makeText(ctx, tr("No messaging app available"), Toast.LENGTH_SHORT).show() }
                    }, modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Filled.Sms, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Text an invite / ask for consent")
                    }
                }
            }
            if (history.isNotEmpty()) {
                item {
                    TextButton(onClick = { confirmClear = true }) { Text("Delete this location history", color = Color(0xFFE53935).readable()) }
                }
            }

            // Location history timeline
            item {
                Text("Location History (7 days)", fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
            }

            if (history.isEmpty()) {
                item {
                    Text("No location history available",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 8.dp))
                }
            }

            // Group by day
            val grouped = history.groupBy { loc ->
                SimpleDateFormat("EEEE, MMM d", Locale.US).format(Date(loc.timestamp))
            }

            grouped.forEach { (day, points) ->
                item {
                    Text(day, fontWeight = FontWeight.Medium, fontSize = 14.sp,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(top = 8.dp))
                }
                items(points.takeLast(20).reversed()) { point ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Text(
                            SimpleDateFormat("h:mm a", Locale.US).format(Date(point.timestamp)),
                            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.width(70.dp)
                        )
                        Box(
                            modifier = Modifier
                                .width(2.dp)
                                .height(20.dp)
                                .background(MaterialTheme.colorScheme.outlineVariant)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            point.address.ifBlank { "%.4f, %.4f".format(point.latitude, point.longitude) },
                            fontSize = 13.sp, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            // Info
            item {
                Spacer(Modifier.height(8.dp))
                Card(modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                    Row(modifier = Modifier.padding(12.dp)) {
                        Icon(Icons.Outlined.Info, null, modifier = Modifier.size(18.dp),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.width(8.dp))
                        Text("Phone: ${member.phone.ifBlank { "none" }}\nAdded: ${SimpleDateFormat("MMM d, yyyy", Locale.US).format(Date(member.addedAt))}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text("Delete location history?") },
            text = { Text("All saved positions for ${member.name} on this phone will be erased.") },
            confirmButton = { TextButton(onClick = { FamilyLocationStore.clearHistory(member.id); confirmClear = false }) { Text("Delete", color = Color(0xFFE53935).readable()) } },
            dismissButton = { TextButton(onClick = { confirmClear = false }) { Text("Cancel") } }
        )
    }
}

// ── Geofence Tab ────────────────────────────────────────────────────────────────

@Composable
private fun GeofenceTab(
    geofences: List<Geofence>,
    members: List<FamilyMember>,
    onAdd: () -> Unit,
    onRemove: (Geofence) -> Unit,
    onToggle: (Geofence, Boolean) -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Safe Zones", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                Button(onClick = onAdd) {
                    Icon(Icons.Filled.AddLocation, null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Add Zone")
                }
            }
        }

        item {
            Text("New zones stay on this phone. Switches and deletion below affect local alerts only. Manage shared copies separately.",
                style = MaterialTheme.typography.bodySmall)
            if (Prefs.orgToken.isNotBlank()) SharedZones(geofences)
        }
        if (geofences.isEmpty()) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(24.dp).fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(Icons.Outlined.FmdGood, null, modifier = Modifier.size(48.dp),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(8.dp))
                        Text("No safe zones yet", fontWeight = FontWeight.SemiBold)
                        Text("Create safe zones like Home, School, or Work to get\narrival and departure alerts for your family",
                            style = MaterialTheme.typography.bodySmall,
                            textAlign = TextAlign.Center,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }

        items(geofences, key = { it.id }) { fence ->
            val emoji = when (fence.icon) {
                "home" -> "🏠"; "school" -> "🏫"; "work" -> "🏢"; "gym" -> "🏋️"; else -> "📍"
            }
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(emoji, fontSize = 28.sp)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(raw(fence.name), fontWeight = FontWeight.SemiBold)
                        Text("Radius: ${fence.radiusMeters.toInt()}m • " +
                            (if (fence.alertOnEnter) "Enter " else "") +
                            (if (fence.alertOnExit) "Exit" else ""),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        // Show which members are currently inside
                        val insideMembers = members.filter { GeofenceManager.isMemberInside(it.id, fence.id) }
                        if (insideMembers.isNotEmpty()) {
                            Text("Inside: ${insideMembers.joinToString { it.name }}",
                                fontSize = 12.sp, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                    Switch(checked = fence.enabled, onCheckedChange = { onToggle(fence, it) }, modifier = Modifier.spoken("Local alerts for ${fence.name}"))
                    IconButton(onClick = { onRemove(fence) }) {
                        Icon(Icons.Filled.Delete, "Delete ${fence.name}", tint = Color(0xFFE53935).readable(), modifier = Modifier.size(20.dp))
                    }
                }
            }
        }
    }
}

// ── Activity Tab ────────────────────────────────────────────────────────────────

@Composable
private fun ActivityTab(
    events: List<GeofenceTransition>,
    members: List<FamilyMember>,
    geofences: List<Geofence>,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item {
            Text("Recent Activity", fontWeight = FontWeight.Bold, fontSize = 18.sp)
        }

        if (events.isEmpty()) {
            item {
                Text("No geofence activity yet. Events will appear here when family members arrive at or leave your safe zones.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 16.dp))
            }
        }

        items(events) { event ->
            val member = members.firstOrNull { it.id == event.memberId }
            val fence = geofences.firstOrNull { it.id == event.geofenceId }
            if (member != null && fence != null) {
                val emoji = when (event.event) {
                    GeofenceEvent.ENTER -> "➡️"
                    GeofenceEvent.EXIT -> "⬅️"
                    GeofenceEvent.DWELL -> "⏳"
                }
                val verb = when (event.event) {
                    GeofenceEvent.ENTER -> "arrived at"
                    GeofenceEvent.EXIT -> "left"
                    GeofenceEvent.DWELL -> "stayed at"
                }
                Card(modifier = Modifier.fillMaxWidth()) {
                    Row(modifier = Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(emoji, fontSize = 20.sp)
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("${member.name} $verb ${fence.name}", fontWeight = FontWeight.Medium)
                            Text(SimpleDateFormat("h:mm a, MMM d", Locale.US).format(Date(event.timestamp)),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }
}

// ── Dialogs ─────────────────────────────────────────────────────────────────────

@Composable
private fun AddMemberDialog(onDismiss: () -> Unit, onAdd: (String, String, Boolean) -> Unit) {
    var name by remember { mutableStateOf("") }
    var phone by remember { mutableStateOf("") }
    var consent by remember { mutableStateOf(false) }
    val digits = phone.count { it.isDigit() }
    val phoneOk = digits in 7..15 && phone.all { it.isDigit() || it in "+-() ." }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add Family Member") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = name, onValueChange = { name = it },
                    label = { Text("Name") },
                    singleLine = true, modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = phone, onValueChange = { phone = it },
                    label = { Text("Phone number") },
                    isError = phone.isNotBlank() && !phoneOk,
                    supportingText = { if (phone.isNotBlank() && !phoneOk) Text("Enter 7 to 15 digits") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                    singleLine = true, modifier = Modifier.fillMaxWidth()
                )
                Row(modifier = Modifier.toggleRow(consent, role = Role.Checkbox) { consent = it }, verticalAlignment = Alignment.Top) {
                    Checkbox(checked = consent, onCheckedChange = null, modifier = Modifier.padding(14.dp))
                    Text("This person has agreed to be a ShieldLark contact (SOS texts and safe zones). You can ask them from their profile.",
                        style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 12.dp))
                }
            }
        },
        confirmButton = {
            Button(onClick = { onAdd(name.trim(), phone.trim(), consent) },
                enabled = name.isNotBlank() && phoneOk) {
                Text("Add")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun AddGeofenceDialog(
    onDismiss: () -> Unit,
    onAdd: (String, Double, Double, Float, String) -> Unit,
) {
    var name by remember { mutableStateOf("") }
    var lat by remember { mutableStateOf("") }
    var lng by remember { mutableStateOf("") }
    var radius by remember { mutableStateOf("200") }
    var selectedIcon by remember { mutableStateOf("home") }
    val latV = lat.toDoubleOrNull()?.takeIf { it in -90.0..90.0 }
    val lngV = lng.toDoubleOrNull()?.takeIf { it in -180.0..180.0 }
    val radV = radius.toFloatOrNull()?.takeIf { it in 50f..50_000f }
    val here by FamilyLocationService.lastLocation.collectAsState()

    val icons = listOf("home" to "🏠 Home", "school" to "🏫 School", "work" to "🏢 Work",
        "gym" to "🏋️ Gym", "custom" to "📍 Custom")

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add Safe Zone") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = name, onValueChange = { name = it },
                    label = { Text("Zone name") },
                    singleLine = true, modifier = Modifier.fillMaxWidth()
                )
                // Icon selector
                FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    icons.forEach { (key, label) ->
                        FilterChip(
                            selected = selectedIcon == key,
                            onClick = { selectedIcon = key; if (name.isBlank()) name = label.substringAfter(" ") },
                            label = { Text(label.substringBefore(" "), fontSize = 18.sp) },
                        )
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = lat, onValueChange = { lat = it },
                        label = { Text("Latitude") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                        singleLine = true, modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = lng, onValueChange = { lng = it },
                        label = { Text("Longitude") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                        singleLine = true, modifier = Modifier.weight(1f)
                    )
                }
                OutlinedButton(
                    onClick = { here?.let { lat = "%.6f".format(Locale.US, it.latitude); lng = "%.6f".format(Locale.US, it.longitude) } },
                    enabled = here != null, modifier = Modifier.fillMaxWidth()
                ) { Text(if (here != null) "Use my current location" else "Use my location (turn on sharing to get a fix)") }
                OutlinedTextField(
                    value = radius, onValueChange = { radius = it },
                    isError = radV == null,
                    supportingText = { if (radV == null) Text("50 to 50,000 meters") },
                    label = { Text("Radius (meters)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true, modifier = Modifier.fillMaxWidth()
                )
                Text("Latitude -90 to 90, longitude -180 to 180. Tip: use the button above while standing at the place, or copy coordinates from a maps app.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    onAdd(name.trim(), latV!!, lngV!!, radV!!, selectedIcon)
                },
                enabled = name.isNotBlank() && latV != null && lngV != null && radV != null
            ) { Text("Add") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun SosSettingsDialog(onDismiss: () -> Unit) {
    var message by remember { mutableStateOf(Prefs.sosMessage) }
    val ctx = LocalContext.current
    var recordAudio by remember { mutableStateOf(FamilySosManager.recordAudio(ctx)) }
    val smsMicPerm = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("SOS Settings") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = message, onValueChange = { message = it },
                    label = { Text("Emergency message") },
                    modifier = Modifier.fillMaxWidth(), maxLines = 3,
                )
                Text("Sends a text to your contacts. Emergency services are not called.",
                    style = MaterialTheme.typography.bodySmall)
                Row(modifier = Modifier.toggleRow(recordAudio) {
                        recordAudio = it
                        if (it && ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) smsMicPerm.launch(arrayOf(Manifest.permission.RECORD_AUDIO))
                    }, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Record audio", fontWeight = FontWeight.Medium)
                        Text("Records the microphone while SOS is active and keeps it only on this phone. Recordings are listed below.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = recordAudio, onCheckedChange = null)
                }
                SosRecordingsList()
            }
        },
        confirmButton = {
            Button(onClick = {
                Prefs.sosMessage = message
                FamilySosManager.setRecordAudio(ctx, recordAudio)
                // The SOS text needs SMS permission; ask now rather than failing in an emergency.
                if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.SEND_SMS) != PackageManager.PERMISSION_GRANTED)
                    smsMicPerm.launch(arrayOf(Manifest.permission.SEND_SMS))
                onDismiss()
            }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

/** Audio saved during past SOS alerts: play it back or delete it. Files never leave this phone. */
@Composable
private fun SosRecordingsList() {
    val ctx = LocalContext.current
    var files by remember { mutableStateOf(FamilySosManager.getRecordings(ctx)) }
    var playing by remember { mutableStateOf<String?>(null) }
    val player = remember { arrayOfNulls<android.media.MediaPlayer>(1) }
    DisposableEffect(Unit) { onDispose { runCatching { player[0]?.release() }; player[0] = null } }
    fun stopPlayback() { runCatching { player[0]?.release() }; player[0] = null; playing = null }
    if (files.isEmpty()) return
    HorizontalDivider()
    Text("SOS recordings", fontWeight = FontWeight.Medium)
    files.take(10).forEach { f ->
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(java.text.SimpleDateFormat("MMM d, h:mm a", java.util.Locale.US).format(java.util.Date(f.lastModified())), style = MaterialTheme.typography.bodySmall)
                Text("${(f.length() / 1024).coerceAtLeast(1)} KB", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            TextButton({
                if (playing == f.name) stopPlayback() else {
                    stopPlayback()
                    runCatching {
                        player[0] = android.media.MediaPlayer().apply {
                            setDataSource(f.absolutePath); prepare(); start()
                            setOnCompletionListener { stopPlayback() }
                        }
                        playing = f.name
                    }.onFailure { Toast.makeText(ctx, tr("Could not play this recording"), Toast.LENGTH_SHORT).show() }
                }
            }) { Text(if (playing == f.name) "Stop" else "Play") }
            TextButton({
                if (playing == f.name) stopPlayback()
                FamilySosManager.deleteRecording(f); files = FamilySosManager.getRecordings(ctx)
            }) { Text("Delete") }
        }
    }
}

// ── Utilities ────────────────────────────────────────────────────────────────────

/** A family member's real-time position: asks their phone to report every few seconds and follows them on the map. */
@Composable
private fun LiveMemberMap(member: FamilyMember, loc: LocationPoint?) {
    val ctx = LocalContext.current
    val lives by app.vigil.security.family.FamilySync.liveUntil.collectAsState()
    var requested by remember { mutableStateOf<Boolean?>(null) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(member.id) {
        var lastAsk = 0L
        while (true) {
            withContext(Dispatchers.IO) {
                if (System.currentTimeMillis() - lastAsk > 4 * 60_000) { requested = app.vigil.security.family.FamilySync.requestLive(member.id); lastAsk = System.currentTimeMillis() }
                app.vigil.security.family.FamilySync.pull(ctx, force = true)
            }
            now = System.currentTimeMillis()
            kotlinx.coroutines.delay(5_000)
        }
    }
    val isLive = (lives[member.id] ?: 0L) > now && loc != null && now - loc.timestamp < 60_000
    Column(Modifier.fillMaxWidth()) {
        // a11y-ok: the box is the map; the one short line in it has 320 dp of room
        Box(Modifier.fillMaxWidth().height(320.dp)) {
            if (loc != null) LeafletMapView(members = listOf(member), geofences = emptyList(), latest = mapOf(member.id to loc), modifier = Modifier.fillMaxSize())
            else Text("Waiting for ${member.name}'s location…", Modifier.align(Alignment.Center))
        }
        Surface(color = MaterialTheme.colorScheme.surfaceVariant, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                Text(
                    when {
                        isLive -> "● LIVE · updated ${((now - loc!!.timestamp) / 1000).coerceAtLeast(0)}s ago"
                        requested == false -> "Couldn't reach ${member.name}'s phone. Showing the last known location."
                        loc != null -> "Connecting to ${member.name}'s phone… last seen ${formatAge(now - loc.timestamp)}"
                        else -> "Connecting to ${member.name}'s phone…"
                    },
                    fontWeight = FontWeight.SemiBold, color = if (isLive) Color(0xFF2E7D32).readable() else MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (loc != null) Text(loc.address.ifBlank { "%.5f, %.5f".format(loc.latitude, loc.longitude) }, style = MaterialTheme.typography.bodySmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalArrangement = Arrangement.Center) {
                    if (member.phone.isNotBlank()) {
                        Text("📞 ${member.phone}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                        TextButton(onClick = { runCatching { ctx.startActivity(Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + Uri.encode(member.phone)))) } }) { Text("Call") }
                        TextButton(onClick = { runCatching { ctx.startActivity(Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:" + Uri.encode(member.phone)))) } }) { Text("Text") }
                    } else Spacer(Modifier.weight(1f))
                    if (loc != null) TextButton(onClick = {
                        runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("geo:${loc.latitude},${loc.longitude}?q=${loc.latitude},${loc.longitude}(${Uri.encode(member.name)})"))) }
                    }) { Text("Directions") }
                }
            }
        }
    }
}

private fun formatAge(ms: Long): String = when {
    ms < 60_000 -> "just now"
    ms < 3_600_000 -> "${ms / 60_000}m ago"
    ms < 86_400_000 -> "${ms / 3_600_000}h ago"
    else -> "${ms / 86_400_000}d ago"
}

private fun ensureSelfMember(ctx: Context) {
    if (FamilyLocationStore.getSelf() != null) return
    FamilyLocationStore.addMember(
        FamilyMember(
            name = "Me",
            phone = Prefs.ownNumber,
            isSelf = true,
        )
    )
}

/** A shared copy belongs to a specific household. Always read authoritative IDs before changing it. */
@Composable
private fun SharedZones(local: List<Geofence>) {
    val scope = rememberCoroutineScope()
    var families by remember { mutableStateOf<List<FamilySync.Audience>?>(null) }
    var message by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var question by remember { mutableStateOf<Pair<String, () -> Unit>?>(null) }
    fun refresh(action: (() -> Unit)? = null) {
        if (busy) return
        busy = true
        families = null
        message = "Checking shared zones…"
        scope.launch {
            try {
                families = withContext(Dispatchers.IO) { action?.invoke(); FamilySync.audiences() }
                message = if (families.isNullOrEmpty()) "No family groups you manage." else "Shared zones are up to date."
            } catch (cancel: kotlinx.coroutines.CancellationException) { throw cancel }
            catch (_: Exception) { message = "Could not verify shared zones. Refresh to check before trying again." }
            finally { busy = false }
        }
    }
    OutlinedButton({ refresh() }, enabled = !busy) { Text("Manage shared zones") }
    if (message.isNotBlank()) Text(message, Modifier.announced(), style = MaterialTheme.typography.bodySmall)
    for (family in families.orEmpty()) {
        Text(family.name+" · #"+family.id, fontWeight = FontWeight.Bold)
        for (zone in family.zones) {
            val id = zone.id
            val name = zone.description
            TextButton({
                question = "Stop alerts and remove $name (#$id) for everyone in "+family.name+"?" to {
                    FamilySync.unpublish(family.id, id)
                }
            }) { Text("Stop sharing $name (#$id)") }
        }
        for (g in local.filter { zone -> family.zones.none { it.matches(zone) } }) {
            val description = g.name+" · "+g.latitude+", "+g.longitude+" · "+g.radiusMeters.toInt().coerceAtLeast(50)+" m"
            TextButton({
                question = "Share the name, coordinates and radius of "+description+" with everyone in "+family.name+" (#"+family.id+")? Shared alerts continue until removed here." to {
                    FamilySync.publish(family.id, g)
                    Unit
                }
            }) { Text("Share "+description+" with "+family.name) }
        }
    }
    question?.let { (text, action) ->
        AlertDialog(onDismissRequest = { question = null }, title = { Text("Shared zone") }, text = { Text(text) },
            confirmButton = { TextButton({ question = null; refresh(action) }) { Text("Confirm") } },
            dismissButton = { TextButton({ question = null }) { Text("Cancel") } })
    }
}
