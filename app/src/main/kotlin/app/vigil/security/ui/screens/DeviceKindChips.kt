package app.vigil.security.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import app.vigil.security.i18n.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import app.vigil.security.radar.DeviceKind

/** "All (12) · Trackers (1) · Computers (3) · …": only groups that have devices right now are shown. Tap again to clear. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceKindChips(counts: Map<DeviceKind, Int>, selected: DeviceKind?, onSelect: (DeviceKind?) -> Unit, modifier: Modifier = Modifier) {
    Row(modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilterChip(selected = selected == null, onClick = { onSelect(null) }, label = { Text("All (${counts.values.sum()})") })
        DeviceKind.entries.filter { (counts[it] ?: 0) > 0 }.forEach { k ->
            FilterChip(selected = selected == k, onClick = { onSelect(if (selected == k) null else k) }, label = { Text("${k.label} (${counts[k]})") })
        }
    }
}
