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
import app.vigil.security.core.EventLog

@Composable
fun Portal(label:String, icon: ImageVector, modifier:Modifier=Modifier, tile:Boolean=false, open:()->Unit) {
    val c=MaterialTheme.colorScheme
    Surface(onClick=open,modifier=modifier.fillMaxWidth(),shape=MaterialTheme.shapes.medium,
        border=BorderStroke(1.dp,c.outline),color=c.surface) {
        val fill=Modifier.background(Brush.linearGradient(listOf(c.surfaceVariant,c.surface)))
        if(tile) Column(fill.heightIn(min=90.dp).padding(10.dp),horizontalAlignment=Alignment.CenterHorizontally,
            verticalArrangement=Arrangement.spacedBy(6.dp, Alignment.CenterVertically)) {
            Icon(icon,null,Modifier.size(30.dp),tint=c.onSurfaceVariant)
            Text(label,fontWeight=FontWeight.Medium,textAlign=androidx.compose.ui.text.style.TextAlign.Center)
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
    val savedEvents by EventLog.events.collectAsState()
    val events = savedEvents.filter { app.vigil.security.core.NewMessages.visible(it) }
    LazyColumn(Modifier.fillMaxSize().statusBarsPadding(),contentPadding=PaddingValues(18.dp),
        verticalArrangement=Arrangement.spacedBy(12.dp)) {
        item { Text("Cases", modifier = Modifier.asHeading(),style=MaterialTheme.typography.displaySmall) }
        item { Portal("Attack stories", Icons.Outlined.Folder) { nav.go("incidents") } }
        item { Portal("Evidence", Icons.Outlined.Lock) { nav.go("evidence") } }
        item { Portal("Full history",Icons.Outlined.History) { nav.go("log") } }
        item { Text("Recent activity", modifier = Modifier.asHeading(),style=MaterialTheme.typography.titleLarge) }
        if(events.isEmpty()) item { Text("No events recorded on this device.") }
        items(events.take(20)) { EventRow(it) }
    }
}
