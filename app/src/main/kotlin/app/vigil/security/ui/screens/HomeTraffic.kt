package app.vigil.security.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.traffic.*
import app.vigil.security.ui.largeText
import kotlinx.coroutines.awaitCancellation

/** Hold the session at screen scope, independent of recycling rows when scrolling. */
@Composable
internal fun HomeMeterSession() {
    val owner = LocalLifecycleOwner.current
    LaunchedEffect(owner) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            TrafficWatch.enter(home = true)
            try { awaitCancellation() } finally { TrafficWatch.leave(home = true) }
        }
    }
}

private val receive = Color(0xff54e7fa) // a11y-on: #18396d
private val send = Color(0xffb9a4ff) // a11y-on: #18396d
private val changed = Color(0xffffc366) // a11y-on: #18396d

@Composable
internal fun HomeTraffic(compact: Boolean, open: () -> Unit) {
    val reading by TrafficWatch.current.collectAsState()
    HomeTrafficCard(reading, compact, open)
}

@Composable
internal fun HomeTrafficCard(reading: LiveReading, compact: Boolean, open: () -> Unit) {
    val sample = reading.phone
    val rate = sample.perSecond
    val flag = reading.flag
    val notice = reading.dnsWarning ?: reading.transfer?.takeIf { it.at > (flag?.at ?: -1) }?.title ?: flag?.title
    val colors = MaterialTheme.typography
    Surface(onClick = open, shape = RoundedCornerShape(20.dp), contentColor = Color.White,
        modifier = Modifier.fillMaxWidth(), color = Color(0xff091a3c)) { // a11y-on: #ffffff
        Column(Modifier.background(Brush.linearGradient(listOf(Color(0xff18396d), Color(0xff081735)))) // a11y-on: #ffffff
            .padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Network traffic", Modifier.weight(1f), style = colors.titleMedium, fontWeight = FontWeight.Bold)
                if (!largeText() && sample.trend.size >= 60) {
                    Text("60 seconds", style = colors.bodySmall, color = Color(0xffcadaf5)) // a11y-on: #18396d
                    Spacer(Modifier.width(8.dp))
                }
                Surface(color = Color(0xff205178), shape = RoundedCornerShape(20.dp)) { // a11y-on: #94ffdc
                    Text(when {
                        rate != null -> "Live"
                        sample.trend.size < 2 -> "Starting…"
                        else -> "No reading"
                    }, Modifier.padding(horizontal = 9.dp, vertical = 3.dp), color = Color(0xff94ffdc), // a11y-on: #205178
                        style = colors.labelMedium, fontWeight = FontWeight.Bold)
                }
                Icon(Icons.Outlined.ChevronRight, null, tint = Color.White)
            }
            val inline = compact && !largeText() && androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp >= 380
            val inColor = if (flag?.upload == false) changed else receive
            val outColor = if (flag?.upload == true) changed else send
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) { Direction(true, rate?.incoming, inColor, inline) }
                Column(Modifier.weight(1f)) { Direction(false, rate?.outgoing, outColor, inline) }
                if (inline) Trend(sample.trend, inColor, outColor, Modifier.weight(.9f).height(46.dp))
            }
            if (!inline) Trend(sample.trend, inColor, outColor, Modifier.fillMaxWidth().height(if (compact) 46.dp else 90.dp))
            if (notice != null) {
                val matching = flag?.takeIf { notice == it.title }
                // VPN app identities stay on the protected traffic screen.
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Outlined.Flag, null, tint = changed)
                    Column(Modifier.weight(1f)) {
                        Text(notice, color = changed, fontWeight = FontWeight.Bold)
                        val detail = when {
                            reading.dnsWarning != null -> tr("DNS Guard blocked a risky lookup.")
                            matching != null -> rateDetail(matching, reading.findings.firstOrNull { it.signal == matching }?.time)
                            else -> tr("Open traffic to review this request.")
                        }
                        Text(raw(detail), style = colors.bodySmall)
                        if (matching != null) Text("Tap to see what changed and check apps.", style = colors.bodySmall)
                    }
                    Icon(Icons.Outlined.ChevronRight, null, tint = Color.White)
                }
            } else if (!compact) {
                Text("Incoming is data your phone receives. Outgoing is data it sends.", style = colors.bodySmall)
            }
            if (notice == null && reading.domains) {
                val (seen, blocked) = AdServices.totals(reading.recent)
                if (seen > 0) Text(raw(tr("Trackers seen") + "  " + seen + "    ·    " + tr("Blocked") + "  " + blocked),
                    style = colors.bodyMedium)
            }
        }
    }
}

@Composable
private fun Direction(incoming: Boolean, bytes: Long?, color: Color, inline: Boolean) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(if (incoming) Icons.Outlined.ArrowDownward else Icons.Outlined.ArrowUpward, null,
            Modifier.size(17.dp), tint = color)
        Text(if (incoming) "Incoming" else "Outgoing", style = MaterialTheme.typography.labelLarge)
    }
    Text(raw(bytes?.let { byteLabel(it) + "/s" } ?: "—"), fontWeight = FontWeight.Bold,
        style = if (inline || largeText()) MaterialTheme.typography.titleMedium else MaterialTheme.typography.titleLarge)
}

@Composable
private fun Trend(points: List<Bytes?>, down: Color, up: Color, modifier: Modifier) {
    val samples = points.filterNotNull()
    val description = if (samples.size < 2) "Waiting for traffic samples" else {
        fun trend(first: Long, last: Long) = when { last > first -> "rising"; last < first -> "falling"; else -> "steady" }
        tr("Traffic trend.") + " " + tr("Incoming") + " " + tr(trend(samples.first().incoming, samples.last().incoming)) +
            ". " + tr("Outgoing") + " " + tr(trend(samples.first().outgoing, samples.last().outgoing))
    }
    Canvas(modifier.semantics { contentDescription = tr(description) }) {
        val top = points.filterNotNull().maxOfOrNull { maxOf(it.incoming, it.outgoing) }?.coerceAtLeast(1L) ?: 1L
        val base = size.height - 3.dp.toPx()
        for (i in 0..3) {
            val y = base - (base - 3.dp.toPx()) * i / 3
            drawLine(Color.White.copy(alpha = .12f), Offset(0f, y), Offset(size.width, y))
        }
        fun series(color: Color, value: (Bytes) -> Long) {
            var previous: Offset? = null
            points.forEachIndexed { i, point ->
                val current = point?.let {
                    Offset((60 - points.size + i) * size.width / 59f, base - (base - 3.dp.toPx()) * (value(it).toFloat() / top))
                }
                if (current != null) {
                    previous?.let { drawLine(color, it, current, 2.dp.toPx(), StrokeCap.Round) }
                    if (previous == null || i == points.lastIndex) drawCircle(color, 2.6.dp.toPx(), current)
                }
                previous = current
            }
        }
        series(down) { it.incoming }
        series(up) { it.outgoing }
    }
}
