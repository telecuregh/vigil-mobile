package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.tr
import app.vigil.security.radar.SignalFollower
import app.vigil.security.radar.SkimmerDetector
import app.vigil.security.radar.SkimmerRules
import app.vigil.security.ui.announced
import kotlinx.coroutines.delay

/** The Bluetooth side of the skimmer scan: how long it has listened, what fits, and finding the pump a signal comes from. */
@Composable
internal fun SkimmerSignals(active: Boolean) {
    val signals by SkimmerDetector.signals.collectAsStateWithLifecycle()
    val following by SkimmerDetector.following.collectAsStateWithLifecycle()
    val spots by SkimmerDetector.spots.collectAsStateWithLifecycle()
    val started by SkimmerDetector.startedAt.collectAsStateWithLifecycle()
    val bluetooth by SkimmerDetector.bluetoothActive.collectAsStateWithLifecycle()
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(active) { while (active) { now = System.currentTimeMillis(); delay(1_000) } }

    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (active && bluetooth && signals.none { it.grade == SkimmerRules.Grade.SUSPECT }) {
            val left = ((SkimmerDetector.ENOUGH_MS - (now - started)) / 1000).coerceAtLeast(0)
            if (left > 0) {
                LinearProgressIndicator(progress = { 1f - left / 60f }, Modifier.fillMaxWidth())
                Text("Stay by the pump or machine for a minute. Too early to say.", style = MaterialTheme.typography.bodySmall)
            } else Text("No skimmer radio heard in a minute. That is not proof: many skimmers have no Bluetooth or hide it. Pull on the card slot, and tap to pay if you can.", Modifier.announced(), style = MaterialTheme.typography.bodySmall)
        }
        for (s in signals) Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                val suspect = s.grade == SkimmerRules.Grade.SUSPECT
                Text(if (suspect) "Possible skimmer radio" else "Probably ordinary equipment", fontWeight = FontWeight.Bold,
                    color = if (suspect) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                androidx.compose.material3.Text(listOfNotNull(s.name ?: tr("No name"), s.mac, s.level?.let { "$it dBm" }).joinToString(" · "), style = MaterialTheme.typography.bodySmall)
                s.why.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
                if (suspect) Text("Speed signs, scales and vehicle trackers can have the same radio. Find where the signal is strongest before you decide.", style = MaterialTheme.typography.bodySmall)
                if (active) {
                    if (following != s.mac) OutlinedButton({ SkimmerDetector.follow(s.mac) }) { Text("Find where it comes from") }
                    else Follow(s, spots)
                }
            }
        }
    }
}

@Composable
private fun Follow(s: SkimmerDetector.Signal, spots: List<SkimmerDetector.Spot>) {
    LinearProgressIndicator(progress = { s.level?.let(SignalFollower::share) ?: 0f }, Modifier.fillMaxWidth().height(10.dp))
    Text(when (s.trend) {
        SignalFollower.Trend.WAITING -> "Measuring. The first reading takes about 20 seconds."
        SignalFollower.Trend.CLOSER -> "Getting stronger. You are likely closer."
        SignalFollower.Trend.FARTHER -> "Getting weaker. You are likely farther away."
        SignalFollower.Trend.STEADY -> "No clear change."
        SignalFollower.Trend.LOST -> "Signal lost. Go back to where you last had it."
    }, Modifier.announced(), fontWeight = FontWeight.Bold)
    Text("Stand at each pump for about 30 seconds, holding the phone the same way, then save the reading. The strongest is the one to report. Your body and metal change the signal, so this shows a direction, not a distance.", style = MaterialTheme.typography.bodySmall)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button({ SkimmerDetector.saveSpot() }, enabled = s.level != null) { Text("Save this spot") }
        OutlinedButton({ SkimmerDetector.follow(null) }) { Text("Stop") }
    }
    val best = spots.maxOfOrNull { it.level }
    for (p in spots) androidx.compose.material3.Text(tr("Spot") + " ${p.number}: ${p.level} dBm" + if (spots.size > 1 && p.level == best) " · " + tr("strongest") else "",
        fontWeight = if (p.level == best) FontWeight.Bold else FontWeight.Normal)
    if (spots.size > 1 && spots.count { it.level >= best!! - SignalFollower.CLEAR } > 1) Text("Two spots are too close to call. Measure them again.", style = MaterialTheme.typography.bodySmall)
    Text("Do not open the pump or touch anything inside. Tell the station and the police.", style = MaterialTheme.typography.bodySmall)
}
