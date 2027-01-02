package app.vigil.security.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import app.vigil.security.core.isThreat
import app.vigil.security.core.Severity
import app.vigil.security.ui.theme.Sky
import app.vigil.security.ui.theme.Amber
import androidx.compose.foundation.Canvas
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.runtime.saveable.rememberSaveable

@Composable
fun Portal(label:String, icon: ImageVector, modifier:Modifier=Modifier, tile:Boolean=false, open:()->Unit) {
    val c=MaterialTheme.colorScheme
    Surface(onClick=open,modifier=modifier.fillMaxWidth(),shape=MaterialTheme.shapes.medium,
        border=BorderStroke(1.dp,c.outlineVariant),color=c.surface) {
        val fill=Modifier.fillMaxWidth()
        if(tile) Column(fill.heightIn(min=84.dp).padding(10.dp),horizontalAlignment=Alignment.CenterHorizontally,
            verticalArrangement=Arrangement.spacedBy(6.dp, Alignment.CenterVertically)) {
            Icon(icon,null,Modifier.size(24.dp),tint=c.primary)
            Text(label,style=MaterialTheme.typography.titleSmall,fontWeight=FontWeight.Medium,textAlign=androidx.compose.ui.text.style.TextAlign.Center)
        } else Row(fill.heightIn(min=58.dp).padding(14.dp),verticalAlignment=Alignment.CenterVertically,
            horizontalArrangement=Arrangement.spacedBy(14.dp)) {
            Icon(icon,null,Modifier.size(28.dp),tint=c.primary)
            Text(label, Modifier.weight(1f),style=MaterialTheme.typography.titleMedium)
            Icon(Icons.Outlined.ChevronRight,null)
        }
    }
}

@Composable
fun CasesHub(nav:NavHostController) {
    val events = app.vigil.security.ui.screens.currentActivity()
    var warningsOnly by rememberSaveable { mutableStateOf(false) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(events) {
        while (true) {
            now = System.currentTimeMillis()
            kotlinx.coroutines.delay(60_000L)
        }
    }
    val (window, recent) = remember(events, now) {
        val window = ActivityWindow(now)
        window to events.filter { window.add(it.ts, it.isThreat && it.severity >= Severity.MEDIUM) }
    }
    val matches = if (warningsOnly) recent.filter { it.isThreat && it.severity >= Severity.MEDIUM } else recent
    LazyColumn(Modifier.fillMaxSize().statusBarsPadding(), contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                BrandMark()
                Text("Cases", Modifier.asHeading().weight(1f),style=MaterialTheme.typography.headlineMedium)
                IconButton({ nav.go("log") }) { Icon(Icons.Outlined.History,"Full history") }
            }
        }
        item {
            SecurityPanel {
                Text("Last 24 hours", Modifier.fillMaxWidth().asHeading(), style = MaterialTheme.typography.titleMedium)
                Text("Events · ${recent.size}    Warnings · ${window.warnings.sum()}", Modifier.fillMaxWidth(),
                    style = MaterialTheme.typography.bodyMedium)
                val base = Sky
                val accent = Amber
                Canvas(Modifier.fillMaxWidth().height(56.dp).decorative()) {
                    val step = size.width / window.counts.size
                    val unit = (size.height - step * .55f) / window.counts.maxOrNull()!!.coerceAtLeast(1)
                    window.counts.forEachIndexed { i, count ->
                        val x = step * (i + .5f)
                        val y = size.height - step * .28f
                        val color = when {
                            count == 0 -> base.copy(alpha = .25f)
                            window.warnings[i] > 0 -> accent
                            else -> base
                        }
                        drawLine(color, Offset(x,y), Offset(x,y-unit*count), step*.55f, StrokeCap.Round)
                    }
                }
                Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.SpaceBetween) {
                    Text("24 hours ago", style = MaterialTheme.typography.labelSmall)
                    Text("Now", style = MaterialTheme.typography.labelSmall)
                }
            }
        }
        item {
            Row(horizontalArrangement=Arrangement.spacedBy(10.dp)) {
                FilterChip(!warningsOnly, { warningsOnly = false }, label = { Text("All events") })
                FilterChip(warningsOnly, { warningsOnly = true }, label = { Text("Warnings") })
            }
        }
        if (matches.isEmpty()) item {
            Text(if (warningsOnly) "No warnings recorded in the past 24 hours." else "No events in the last 24 hours.",
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        items(matches.take(5)) { EventRow(it) }
        item { OutlinedButton({ nav.go("log") }, Modifier.fillMaxWidth()) { Text("Full history") } }
        item { FeatureCard(Icons.Outlined.Search, "ShieldLark Detective", "Trace a warning, start recovery or prepare a report") { nav.go("detective") } }
        item { FeatureCard(Icons.Outlined.Folder, "Attack stories", "See how related alerts fit together") { nav.go("incidents") } }
        item { FeatureCard(Icons.Outlined.Lock, "Evidence", "Review saved records and supporting files") { nav.go("evidence") } }
    }
}
