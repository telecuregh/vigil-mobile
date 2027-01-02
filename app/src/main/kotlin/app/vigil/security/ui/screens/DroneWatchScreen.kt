@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import app.vigil.security.i18n.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.ai.live.LiveAiCard
import app.vigil.security.ai.live.LiveFacts
import app.vigil.security.ai.live.LiveKind
import app.vigil.security.ai.live.SignalTrend
import app.vigil.security.core.RadarPermissions
import app.vigil.security.radar.Drone
import app.vigil.security.radar.DroneRules
import app.vigil.security.radar.DroneWatch
import app.vigil.security.radar.RemoteId
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

/** Drone Watch: what is flying near you, where its pilot is, and a record you can hand to the police. Listening only. */
@Composable
fun DroneWatchScreen() {
    val ctx = LocalContext.current
    val scanning by DroneWatch.scanning.collectAsState()
    val drones by DroneWatch.drones.collectAsState()
    val error by DroneWatch.error.collectAsState()
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { DroneWatch.start(ctx) }
    fun start() { val need = RadarPermissions.missing(ctx); if (need.isEmpty()) DroneWatch.start(ctx) else ask.launch(need) }
    // Listening stops when you leave this screen. Background checks ride on the tracker radar when that is switched on.
    DisposableEffect(Unit) { onDispose { DroneWatch.stop(ctx) } }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Text("Drone Watch", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionCard {
            Text(
                when {
                    !scanning -> "Not listening"
                    drones.isEmpty() -> "Listening. No drone is broadcasting near you."
                    drones.size == 1 -> "1 drone is broadcasting near you"
                    else -> "${drones.size} drones are broadcasting near you"
                },
                style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
            )
            Spacer(Modifier.height(4.dp))
            Text("Drones must broadcast an ID, their position and their pilot's position while they fly. ShieldLark reads that broadcast.",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            error?.let { Spacer(Modifier.height(6.dp)); Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
            Spacer(Modifier.height(10.dp))
            if (scanning) OutlinedButton({ DroneWatch.stop(ctx) }, Modifier.fillMaxWidth()) { Text("Stop listening") }
            else Button({ start() }, Modifier.fillMaxWidth()) { Text("Listen for drones") }
        }

        drones.forEach { d -> DroneCard(d) }

        val trend = remember { SignalTrend() }
        LiveAiCard(LiveKind.DRONES, scene = { LiveFacts.drones(DroneWatch.scanning.value, DroneWatch.drones.value, System.currentTimeMillis(), trend, DroneWatch::alertedToday) })

        SectionCard(title = "If a drone is bothering you") {
            Bullet("Go indoors and close the blinds if it seems to be watching you.")
            Bullet("Share the record from this screen with your local police. They and the FAA can match the ID to its registered owner.")
            Bullet("In the US, report unsafe flying to the FAA at faa.gov/uas (your local Flight Standards office).")
            Bullet("Do not shoot at it, knock it down or use a jammer. Those are federal crimes, even over your own property.")
        }
        SectionCard(title = "What Drone Watch cannot see") {
            Bullet("A drone flown with its Remote ID switched off or removed. That is itself illegal for most drones, and worth reporting.")
            Bullet("Very small drones under the registration weight, which do not have to broadcast.")
            Bullet("Drones beyond radio range, usually a few hundred meters for a phone.")
            Bullet("ShieldLark only listens. It cannot stop, land or take over a drone.")
        }
        Text("ShieldLark alerts you only when one drone stays within ${DroneRules.NEAR_M.toInt()} m of you for ${DroneRules.HOVER_MINUTES} minutes, or comes back on " +
            "${DroneRules.REPEAT_DAYS} different days. A drone passing by is normal.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun DroneCard(d: Drone) {
    val ctx = LocalContext.current
    fun map(lat: Double, lon: Double, label: String) = runCatching {
        ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("geo:$lat,$lon?q=$lat,$lon(${Uri.encode(label)})")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
    SectionCard(title = d.name) {
        val status = RemoteId.statusName(d.status)
        Text(listOf(RemoteId.uaTypeName(d.uaType), status).filter { it.isNotBlank() }.joinToString(", "), style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(6.dp))
        d.distanceM?.let { Bullet("${it.toInt()} m from you") }
        d.heightM?.let { Bullet("${it.toInt()} m above where it took off") }
        d.speedMs?.let { Bullet("Moving at ${"%.0f".format(it * 2.237)} mph") }
        if (d.lat == null) Bullet("Position not received yet")
        if (d.pilotLat == null) Bullet("Pilot position not received yet")
        if (d.operatorId.isNotBlank()) Bullet("Operator ID ${d.operatorId}")
        Bullet("Heard over ${d.via}")
        Spacer(Modifier.height(8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (d.lat != null && d.lon != null) OutlinedButton({ map(d.lat, d.lon, "Drone ${d.name}") }, Modifier.weight(1f)) { Text("Drone on map") }
            if (d.pilotLat != null && d.pilotLon != null) OutlinedButton({ map(d.pilotLat, d.pilotLon, "Pilot of ${d.name}") }, Modifier.weight(1f)) { Text("Pilot on map") }
        }
        Button({
            runCatching {
                ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain")
                    .putExtra(Intent.EXTRA_SUBJECT, "Drone record").putExtra(Intent.EXTRA_TEXT, DroneWatch.evidence(d)), tr("Share drone record")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
        }, Modifier.fillMaxWidth()) { Text("Share record") }
    }
}
