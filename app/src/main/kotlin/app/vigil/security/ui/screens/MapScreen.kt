@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import app.vigil.security.i18n.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.draw.clipToBounds
import app.vigil.security.core.MapSetup
import app.vigil.security.core.PlaceSearch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.osmdroid.tileprovider.cachemanager.CacheManager
import org.osmdroid.tileprovider.tilesource.TileSourceFactory
import org.osmdroid.util.GeoPoint
import org.osmdroid.views.CustomZoomButtonsController
import org.osmdroid.views.MapView
import org.osmdroid.views.overlay.Marker
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.announced

/**
 * The map: satellite or street view, live place search, and "save this area" so the satellite picture of a place is on
 * the phone when there is no signal. Everything you have looked at is also kept automatically.
 */
@Composable
fun MapScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val keyboard = LocalSoftwareKeyboardController.current
    remember { MapSetup.apply(ctx); true }
    var satellite by remember { mutableStateOf(true) }
    var query by remember { mutableStateOf("") }
    var searching by remember { mutableStateOf(false) }
    var places by remember { mutableStateOf<List<PlaceSearch.Place>>(emptyList()) }
    var note by remember { mutableStateOf<String?>(null) }
    var saving by remember { mutableStateOf<Float?>(null) }
    val bg = MaterialTheme.colorScheme.surfaceVariant.toArgb()
    val mapView = remember {
        MapView(ctx).apply {
            contentDescription = tr("Map")
            setTileSource(MapSetup.SATELLITE)
            setMultiTouchControls(true)
            zoomController.setVisibility(CustomZoomButtonsController.Visibility.SHOW_AND_FADEOUT)
            minZoomLevel = 3.0; maxZoomLevel = 20.0
            val start = lastKnownPoint(ctx)
            controller.setZoom(if (start != null) 16.0 else 4.0)
            controller.setCenter(start ?: GeoPoint(39.5, -98.35))
            isTilesScaledToDpi = true
            quietLoading(bg)
        }
    }
    DisposableEffect(Unit) { mapView.onResume(); onDispose { mapView.onPause(); mapView.onDetach() } }

    fun pin(p: GeoPoint, title: String) {
        mapView.overlays.removeAll { it is Marker }
        mapView.overlays += Marker(mapView).apply { position = p; this.title = title; setAnchor(Marker.ANCHOR_CENTER, Marker.ANCHOR_BOTTOM) }
        mapView.controller.setZoom(16.0); mapView.controller.animateTo(p); mapView.invalidate()
    }
    fun search() {
        val q = query.trim(); if (q.length < 2 || searching) return
        keyboard?.hide(); searching = true; note = null; places = emptyList()
        scope.launch {
            when (val r = withContext(Dispatchers.IO) { PlaceSearch.search(ctx, q) }) {
                is PlaceSearch.Result.Found -> { places = r.places; if (r.places.isEmpty()) note = "Nothing found for \"$q\"." else if (r.places.size == 1) { pin(GeoPoint(r.places[0].lat, r.places[0].lon), r.places[0].name); places = emptyList() } }
                is PlaceSearch.Result.Failed -> note = r.why
            }
            searching = false
        }
    }
    fun saveArea() {
        if (saving != null) return
        if (!satellite) { note = "Switch to Satellite to save an area. Street maps are kept as you look at them."; return }
        val cm = CacheManager(mapView)
        val box = mapView.boundingBox
        val from = mapView.zoomLevelDouble.toInt().coerceIn(3, 16); val to = (from + 2).coerceAtMost(16)
        val total = cm.possibleTilesInArea(box, from, to)
        if (total > MapSetup.MAX_SAVE_TILES) { note = "That area is too big to save in one go. Zoom in closer and try again."; return }
        saving = 0f; note = null
        runCatching {
            cm.downloadAreaAsync(ctx, box, from, to, object : CacheManager.CacheManagerCallback {
                override fun onTaskComplete() { saving = null; note = "Saved. This area now works without a signal." }
                override fun onTaskFailed(errors: Int) { saving = null; note = "Saved, but $errors pieces could not be fetched. Try again on a better connection." }
                override fun updateProgress(progress: Int, currentZoomLevel: Int, zoomMin: Int, zoomMax: Int) { saving = (progress.toFloat() / total.coerceAtLeast(1)).coerceIn(0f, 1f) }
                override fun downloadStarted() {}
                override fun setPossibleTilesInArea(total: Int) {}
            })
        }.onFailure { saving = null; note = "Could not save this area. Check your connection." }
    }

    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(query, { query = it }, Modifier.weight(1f), singleLine = true, label = { Text("Search a place or address") },
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search), keyboardActions = KeyboardActions(onSearch = { search() }))
                Button({ search() }, enabled = !searching && query.trim().length >= 2, modifier = Modifier.padding(top = 8.dp)) { Text(if (searching) "Searching" else "Search") }
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                FilterChip(satellite, { satellite = true; mapView.setTileSource(MapSetup.SATELLITE); mapView.invalidate() }, { Text("Satellite") })
                FilterChip(!satellite, { satellite = false; mapView.setTileSource(TileSourceFactory.MAPNIK); mapView.invalidate() }, { Text("Street") })
                OutlinedButton({ lastKnownPoint(ctx)?.let { pin(it, "You are here") } ?: run { note = "ShieldLark does not have your location yet." } }) { Text("Where I am") }
            }
            saving?.let { LinearProgressIndicator(progress = { it }, modifier = Modifier.fillMaxWidth()) }
            note?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        if (places.isNotEmpty()) {
            Surface(tonalElevation = 2.dp) {
                Column(Modifier.fillMaxWidth().heightIn(max = 220.dp).verticalScroll(rememberScrollState())) {
                    places.forEach { p ->
                        Text(raw(p.name), Modifier.fillMaxWidth().clickable(role = Role.Button) { pin(GeoPoint(p.lat, p.lon), p.name); places = emptyList() }.padding(horizontal = 16.dp, vertical = 10.dp),
                            style = MaterialTheme.typography.bodyMedium)
                        HorizontalDivider()
                    }
                }
            }
        }
        Box(Modifier.weight(1f).fillMaxWidth().clipToBounds()) { AndroidView(factory = { mapView }, modifier = Modifier.fillMaxSize()) }
        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Button({ saveArea() }, Modifier.fillMaxWidth(), enabled = saving == null) { Text(if (saving == null) "Save this area for offline use" else "Saving this area") }
            Text(if (satellite) "Imagery: USGS The National Map (United States). Search: © OpenStreetMap contributors." else "Map and search: © OpenStreetMap contributors.",
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
