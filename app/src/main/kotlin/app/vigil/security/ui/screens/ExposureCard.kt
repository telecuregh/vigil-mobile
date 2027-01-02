package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Text
import app.vigil.security.identity.ExposureAudit
import app.vigil.security.identity.ExposureAudit.Clue
import app.vigil.security.ui.Bullet

@Composable
internal fun ExposureCard() {
    var open by remember { mutableStateOf(false) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Text("Personal exposure audit", style = MaterialTheme.typography.titleMedium)
            Text("Review your public profile for clues someone could use to impersonate you.")
            OutlinedButton({ open = true }) { Text("Review my exposure") }
        }
    }
    if (!open) return
    var sample by remember { mutableStateOf("") }
    var chosen by remember { mutableStateOf(emptySet<Clue>()) }
    var reviewed by remember { mutableStateOf(false) }
    val detected = remember(sample) { ExposureAudit.detect(sample) }
    AlertDialog(onDismissRequest = { open = false }, title = { Text("What is public about you?") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("This checks only what you provide. No web search. ShieldLark discards the review when you close it. Leave out passwords, codes and ID numbers.")
                OutlinedTextField(sample, { sample = it.take(4000); reviewed = false },
                    label = { Text("Optional public bio or post") }, maxLines = 4, modifier = Modifier.fillMaxWidth())
                if (sample.isNotBlank()) Text("Suggested from your text · ${detected.size}. Correct the suggestions or add anything else below.")
                val selected = if (reviewed) chosen else detected + chosen
                for (clue in Clue.entries) {
                    FilterChip(clue in selected, {
                        chosen = if (clue in selected) selected - clue else selected + clue
                        reviewed = true
                    }, { Text(clue.question) })
                }
                Text("Steps to take", style = MaterialTheme.typography.titleMedium)
                if (selected.isEmpty()) Text("No clues selected. A short text check cannot rule out exposure.")
                ExposureAudit.priorities(selected).forEach { Bullet(it) }
                selected.forEach { Bullet(it.action) }
            }
        },
        confirmButton = { Button({ open = false }) { Text("Close and clear") } },
        dismissButton = { TextButton({ sample = ""; chosen = emptySet(); reviewed = false }) { Text("Reset") } })
}
