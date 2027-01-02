@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.drawable.BitmapDrawable
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import app.vigil.security.i18n.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import app.vigil.security.core.Prefs
import app.vigil.security.core.Units
import app.vigil.security.radar.BluetoothTracker
import app.vigil.security.radar.BluetoothTracker.AlertLevel
import app.vigil.security.radar.Estimate
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import org.osmdroid.util.GeoPoint
import org.osmdroid.views.MapView
import org.osmdroid.views.overlay.Marker
import org.osmdroid.views.overlay.Polygon
import org.osmdroid.views.overlay.Polyline
import app.vigil.security.ui.theme.readable
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.spoken
import app.vigil.security.ui.asHeading

/** Which device the live map should open on (set by "Show on map" before opening the screen). */
object TrackerMapFocus { val mac = MutableStateFlow<String?>(null) }

// Pins and rings on the map, whose tiles are always light; text uses .readable().
private val FOLLOW = Color(0xFFC62828)   // a11y-on: #F2EFE9 icon
private val TAG = Color(0xFFD65F00)   // a11y-on: #F2EFE9 icon
private val OTHER = Color(0xFF607D8B)   // a11y-on: #F2EFE9 icon
private val ME = Color(0xFF1E88E5)   // a11y-on: #F2EFE9 icon

private data class MapItem(val d: BluetoothTracker.TrackedDevice, val est: Estimate?, val color: Color, val label: String)

/**
 * Live map of what Vigil's Bluetooth radar hears: your position, and for each device a circle where it most likely is.
 * Bluetooth gives distance, not direction, so a device heard from one spot is a circle around you; as you walk, every
 * spot narrows it, and the circle moves onto the device. The phone's own positions where a tag was heard are drawn as its trail.
 */
@Composable
fun TrackerMapScreen() {
    val ctx = LocalContext.current
    val devices by BluetoothTracker.devices.collectAsState()
    val fix by BluetoothTracker.myFix.collectAsState()
    val monitoring by BluetoothTracker.monitoring.collectAsState()
    val error by BluetoothTracker.lastError.collectAsState()
    var showAll by remember { mutableStateOf(false) }
    var selected by remember { mutableStateOf(TrackerMapFocus.mac.value) }
    var findMac by remember { mutableStateOf<String?>(null) }
    var tick by remember { mutableIntStateOf(0) }
    var recenter by remember { mutableIntStateOf(1) }
    var startedHere by remember { mutableStateOf(false) }
    findMac?.let { m -> FindTrackerDialog(m) { findMac = null } }

    val perms = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        if (BluetoothTracker.hasScanPermission(ctx) && !BluetoothTracker.monitoring.value) startedHere = BluetoothTracker.startMonitoring(ctx)
    }
    LaunchedEffect(Unit) {
        val missing = app.vigil.security.core.RadarPermissions.missing(ctx)
        if (missing.isNotEmpty()) perms.launch(missing)
        else if (!BluetoothTracker.monitoring.value) startedHere = BluetoothTracker.startMonitoring(ctx)
    }
    // Fast location and scanning only while this map is on screen.
    DisposableEffect(Unit) {
        BluetoothTracker.setLiveMode(ctx, true)
        onDispose {
            BluetoothTracker.setLiveMode(ctx, false)
            TrackerMapFocus.mac.value = null
            if (startedHere && !Prefs.trackerWatch) runCatching { BluetoothTracker.stopMonitoring() }
        }
    }
    LaunchedEffect(Unit) { while (true) { delay(2_000); tick++ } }

    var mapKind by remember { mutableStateOf<app.vigil.security.radar.DeviceKind?>(null) }   // "Everything nearby" filter; null = all
    val allItems = remember(devices, tick, showAll, selected) {
        devices.filter { d ->
            !d.dismissed && (d.mac == selected || d.alertLevel >= AlertLevel.WARNING ||
                (d.inRange && (showAll || BluetoothTracker.canTrack(d.type))))
        }.sortedBy { it.estimatedDistanceM.let { m -> if (m.isNaN()) 999.0 else m } }
            // Look-alike signals (one phone often sends several) are one pin, at the closest of them.
            .groupBy { if (it.mac == selected) "sel" else BluetoothTracker.lookAlikeKey(it) }.values
            .map { same ->
                val d = same.first()
                val color = when {
                    d.alertLevel >= AlertLevel.WARNING -> FOLLOW
                    BluetoothTracker.canTrack(d.type) -> TAG
                    else -> OTHER
                }
                MapItem(d, BluetoothTracker.estimateFor(d), color, BluetoothTracker.labelFor(d) + if (same.size > 1) " (${same.size} signals)" else "")
            }
    }
    val items = if (!showAll || mapKind == null) allItems else allItems.filter { app.vigil.security.radar.DeviceKinds.of(it.d) == mapKind || it.d.mac == selected }

    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Live map", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(
                "Each circle is where a device most likely is. Bluetooth tells distance, not direction: walk around slowly and " +
                    "every spot you stand at shrinks the circle onto it.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                FilterChip(selected = !showAll, onClick = { showAll = false }, label = { Text("Trackers") })
                FilterChip(selected = showAll, onClick = { showAll = true }, label = { Text("Everything nearby") })
                Spacer(Modifier.weight(1f))
                OutlinedButton({ recenter++ }) { Text("Center") }
            }
            val status = when {
                !BluetoothTracker.hasScanPermission(ctx) -> "Allow Nearby devices and Location to see what's around you."
                !monitoring -> error ?: "Bluetooth scanning is off."
                fix == null -> "Waiting for your location (go near a window or outside)…"
                else -> "You are here (±${Units.short(fix!!.accM.toDouble().coerceAtLeast(1.0))}). Listening…"
            }
            Text(status, style = MaterialTheme.typography.labelMedium, color = if (fix == null || !monitoring) TAG.readable() else MaterialTheme.colorScheme.primary)
        }

        Box(Modifier.fillMaxWidth().weight(1f)) {
            DeviceMap(items, fix, selected, recenter) { selected = it }
        }

        val sel = items.firstOrNull { it.d.mac == selected }
        if (sel != null) {
            Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(sel.label, fontWeight = FontWeight.SemiBold)
                Text(describe(sel), style = MaterialTheme.typography.bodySmall)
                sel.d.identity?.let { Text("How ShieldLark knows: ${it.how}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (BluetoothTracker.canTrack(sel.d.type)) Button({ findMac = sel.d.mac }) { Text("Find it / play sound") }
                    OutlinedButton({ selected = null }) { Text("Close") }
                }
            }
            HorizontalDivider()
        }
        if (showAll && allItems.isNotEmpty())
            DeviceKindChips(allItems.groupingBy { app.vigil.security.radar.DeviceKinds.of(it.d) }.eachCount(), mapKind, { mapKind = it })
        LazyColumn(Modifier.fillMaxWidth().height(200.dp)) {
            if (items.isEmpty()) item {
                Text(
                    if (showAll) "Nothing heard yet. Keep this screen open for a few seconds."
                    else "No trackers around you right now. Tap \"Everything nearby\" to see every Bluetooth device ShieldLark hears.",
                    Modifier.padding(16.dp), style = MaterialTheme.typography.bodySmall
                )
            }
            items(items, key = { it.d.mac }) { it ->
                Row(
                    Modifier.fillMaxWidth().clickable(role = Role.Button) { selected = it.d.mac; recenter++ }.padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(Modifier.size(12.dp).background(it.color.readable(), CircleShape))
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(it.label, style = MaterialTheme.typography.bodyMedium, fontWeight = if (it.d.mac == selected) FontWeight.Bold else FontWeight.Normal)
                        Text(describe(it), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}

private fun describe(it: MapItem): String {
    val d = it.d
    val ago = ((System.currentTimeMillis() - d.lastSeenMs) / 1000).coerceAtLeast(0)
    val heard = if (ago < 10) "heard now" else if (ago < 120) "heard ${ago}s ago" else "heard ${ago / 60} min ago"
    val dist = d.estimatedDistanceM.let { m -> if (m.isNaN()) "" else "about ${Units.short(m)} away" }
    val where = when {
        it.est == null -> "no location yet"
        it.est.distanceOnly -> "somewhere within ${Units.short(it.est.radiusM)} of you; walk around to pin it down"
        else -> "pinned to within ${Units.short(it.est.radiusM)} from ${it.est.spots} spots"
    }
    val follow = if (d.alertLevel >= AlertLevel.WARNING) " · moved with you to ${d.distinctLocations} places" else ""
    return listOf(BluetoothTracker.kindLine(d), dist, heard, where).filter { s -> s.isNotBlank() }.joinToString(" · ") + follow
}

@Composable
private fun DeviceMap(items: List<MapItem>, fix: BluetoothTracker.MyFix?, selected: String?, recenter: Int, onSelect: (String) -> Unit) {
    val ctx = LocalContext.current
    remember {
        app.vigil.security.core.MapSetup.apply(ctx)
        true
    }
    val bg = androidx.compose.material3.MaterialTheme.colorScheme.surfaceVariant.toArgb()
    val mapView = remember {
        MapView(ctx).apply {
            setTileSource(org.osmdroid.tileprovider.tilesource.TileSourceFactory.MAPNIK)
            setMultiTouchControls(true)
            zoomController.setVisibility(org.osmdroid.views.CustomZoomButtonsController.Visibility.SHOW_AND_FADEOUT)
            minZoomLevel = 3.0; maxZoomLevel = 21.0
            // Open where you are (latest fix, else the phone's last known spot), not on the whole US and then jump.
            val start = fix?.let { GeoPoint(it.lat, it.lng) } ?: lastKnownPoint(ctx)
            controller.setZoom(if (start != null) 19.0 else 4.0)
            controller.setCenter(start ?: GeoPoint(39.5, -98.35))
            isTilesScaledToDpi = true
            quietLoading(bg)
        }
    }
    var centeredFor by remember { mutableIntStateOf(0) }
    DisposableEffect(Unit) {
        mapView.onResume()
        onDispose { mapView.onPause(); mapView.onDetach() }
    }
    AndroidView(factory = { mapView }, modifier = Modifier.fillMaxSize().spoken("Map of the devices listed below"), update = { mv ->
        mv.overlays.clear()
        val sel = items.firstOrNull { it.d.mac == selected }
        // Where the phone was each time Vigil heard the selected device (its trail with you).
        sel?.d?.sightings?.filter { it.latitude != 0.0 || it.longitude != 0.0 }?.takeIf { it.size >= 2 }?.let { trail ->
            mv.overlays += Polyline(mv).apply {
                setPoints(trail.map { GeoPoint(it.latitude, it.longitude) })
                outlinePaint.color = sel.color.copy(alpha = 0.7f).toArgb(); outlinePaint.strokeWidth = 6f
                setInfoWindow(null)
            }
        }
        for (it in items.sortedBy { i -> i.d.mac == selected }) {
            val e = it.est ?: continue
            val center = GeoPoint(e.lat, e.lng)
            val isSel = it.d.mac == selected
            mv.overlays += Polygon(mv).apply {
                points = Polygon.pointsAsCircle(center, e.radiusM)
                fillPaint.color = it.color.copy(alpha = if (e.distanceOnly) 0.06f else if (isSel) 0.30f else 0.18f).toArgb()
                outlinePaint.color = it.color.toArgb(); outlinePaint.strokeWidth = if (isSel) 6f else 3f
                setInfoWindow(null)
                setOnClickListener { _, _, _ -> onSelect(it.d.mac); true }
            }
            // A pin only once it's actually located; a distance-only reading is just the ring around you.
            if (!e.distanceOnly) mv.overlays += Marker(mv).apply {
                position = center
                setAnchor(Marker.ANCHOR_CENTER, Marker.ANCHOR_CENTER)
                icon = dot(ctx, it.color, if (isSel) 22 else 16)
                setOnMarkerClickListener { _, _ -> onSelect(it.d.mac); true }
            }
        }
        fix?.let { f ->
            val me = GeoPoint(f.lat, f.lng)
            if (f.accM > 0) mv.overlays += Polygon(mv).apply {
                points = Polygon.pointsAsCircle(me, f.accM.toDouble())
                fillPaint.color = ME.copy(alpha = 0.12f).toArgb(); outlinePaint.color = ME.copy(alpha = 0.5f).toArgb(); outlinePaint.strokeWidth = 2f
                setInfoWindow(null)
            }
            mv.overlays += Marker(mv).apply {
                position = me; setAnchor(Marker.ANCHOR_CENTER, Marker.ANCHOR_CENTER); icon = dot(ctx, ME, 18); setInfoWindow(null)
            }
            if (centeredFor != recenter) {
                val first = centeredFor == 0
                centeredFor = recenter
                val target = sel?.est?.takeIf { !it.distanceOnly }?.let { GeoPoint(it.lat, it.lng) } ?: me
                // The first centering just places the map (no fly-over); later ones, after a tap, glide.
                mv.controller.setZoom(19.0); if (first) mv.controller.setCenter(target) else mv.controller.animateTo(target)
            }
        }
        mv.invalidate()
    })
}

/** The phone's last known position (no new location request), so a map opens where you are instead of jumping there. */
internal fun lastKnownPoint(ctx: Context): GeoPoint? = runCatching {
    val lm = ctx.getSystemService(Context.LOCATION_SERVICE) as android.location.LocationManager
    lm.getProviders(true).mapNotNull { p -> runCatching { lm.getLastKnownLocation(p) }.getOrNull() }.maxByOrNull { it.time }
        ?.let { GeoPoint(it.latitude, it.longitude) }
}.getOrNull()

/** While map tiles load, show the screen's own color instead of the gray checkerboard (the flash when a map opens). */
internal fun MapView.quietLoading(bg: Int) {
    setBackgroundColor(bg)
    overlayManager.tilesOverlay.loadingBackgroundColor = bg
    overlayManager.tilesOverlay.loadingLineColor = bg
}

private fun dot(ctx: Context, color: Color, sizeDp: Int): BitmapDrawable {
    val px = (sizeDp * ctx.resources.displayMetrics.density).toInt().coerceAtLeast(8)
    val bmp = Bitmap.createBitmap(px, px, Bitmap.Config.ARGB_8888)
    val c = Canvas(bmp)
    val p = Paint(Paint.ANTI_ALIAS_FLAG)
    p.color = android.graphics.Color.WHITE; c.drawCircle(px / 2f, px / 2f, px / 2f, p)
    p.color = color.toArgb(); c.drawCircle(px / 2f, px / 2f, px / 2f - px * 0.15f, p)
    return BitmapDrawable(ctx.resources, bmp)
}
