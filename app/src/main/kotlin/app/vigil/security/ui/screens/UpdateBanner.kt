@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.vigil.security.update.UpdateManager
import app.vigil.security.update.UpdateState
import app.vigil.security.ui.roomyLines

/** True when Home shows the update card: a new version (not put off), downloading, ready, or installing. */
fun showUpdateBanner(s: UpdateState, putOff: Int): Boolean = when (s) {
    is UpdateState.Available -> s.m.mandatory || s.m.versionCode != putOff
    is UpdateState.Error, is UpdateState.Confirm, UpdateState.Checking, is UpdateState.Downloading, is UpdateState.Ready, is UpdateState.NeedsPermission, UpdateState.Installing -> true
    else -> false
}

/** One tap to update: download, check it's genuine (signed manifest, SHA-256, same signing certificate), install. */
@Composable
fun UpdateBanner(s: UpdateState, onLater: (Int) -> Unit) {
    val ctx = LocalContext.current
    Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(20.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            when (s) {
                UpdateState.Checking -> Text("Checking for updates…")
                is UpdateState.Error -> {
                    Text("Update interrupted", fontWeight = FontWeight.Bold)
                    Text(s.msg)
                    FlowRow {
                        Button({ UpdateManager.retryCheck(ctx) }) { Text("Check again") }
                        TextButton({ UpdateManager.state.compareAndSet(s, UpdateState.Idle) }) { Text("Dismiss") }
                    }
                }
                is UpdateState.Confirm -> {
                    Text("Android needs your confirmation", fontWeight = FontWeight.Bold)
                    Button({ UpdateManager.confirmInstall(ctx,s) }) { Text("Open installer") }
                }
                is UpdateState.Available -> {
                    Text("ShieldLark ${s.m.versionName} is available", fontWeight = FontWeight.Bold)
                    if (s.m.notes.isNotBlank()) Text(s.m.notes, style = MaterialTheme.typography.bodySmall, maxLines = roomyLines(3), overflow = TextOverflow.Ellipsis)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Button({ UpdateManager.updateNow(ctx, s.m) }, shape = RoundedCornerShape(14.dp)) { Text("Update") }
                        if (!s.m.mandatory) TextButton({ onLater(s.m.versionCode) }) { Text("Later") }
                    }
                }
                is UpdateState.Downloading -> {
                    Text(if (s.progress >= 1f) "Checking the update is genuine…" else if (s.progress == 0f) "Connecting to the update service…" else "Downloading ShieldLark ${s.m.versionName}… ${(s.progress * 100).toInt()}%", fontWeight = FontWeight.SemiBold)
                    if (s.progress > 0f && s.progress < 1f) LinearProgressIndicator(progress = { s.progress }, modifier = Modifier.fillMaxWidth()) else LinearProgressIndicator(Modifier.fillMaxWidth())
                }
                is UpdateState.Ready -> {
                    Text("ShieldLark update ready to install", fontWeight = FontWeight.Bold)
                    Button({ UpdateManager.install(ctx, s.path) }, shape = RoundedCornerShape(14.dp)) { Text("Install") }
                }
                is UpdateState.NeedsPermission -> {
                    Text("Allow ShieldLark to install its updates", fontWeight = FontWeight.Bold)
                    Text("Android asks once. Turn on \"Allow from this source\" for ShieldLark, then come back: the update installs by itself.", style = MaterialTheme.typography.bodySmall)
                    Button({ UpdateManager.requestInstallPermission(ctx) }, shape = RoundedCornerShape(14.dp)) { Text("Allow and install") }
                }
                UpdateState.Installing -> Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                    Text("  Installing… ShieldLark closes for a moment and is then up to date.", style = MaterialTheme.typography.bodySmall)
                }
                else -> {}
            }
        }
    }
}
