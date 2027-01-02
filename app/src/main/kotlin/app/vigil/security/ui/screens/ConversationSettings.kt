package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.vigil.security.ai.ConversationMemory
import app.vigil.security.ai.MemoryRules
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.Remembered
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.toggleRow
import app.vigil.security.voice.TurnAssembler
import app.vigil.security.voice.VoicePrefs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Settings: how patient Vigil is, talking over it, and what it remembers of the person's words. */
@Composable
internal fun ConversationSettings() {
    val ctx = LocalContext.current.applicationContext
    var pause by remember { mutableFloatStateOf(VoicePrefs.pauseMs(ctx) / 1000f) }
    var talkOver by remember { mutableStateOf(VoicePrefs.talkOver(ctx)) }
    var show by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf(false) }
    val changes by ConversationMemory.changes.collectAsStateWithLifecycle()
    var entries by remember { mutableStateOf(emptyList<Remembered>()) }
    LaunchedEffect(changes) { entries = withContext(Dispatchers.IO) { ConversationMemory.all(ctx) } }
    var on by remember(changes) { mutableStateOf(ConversationMemory.enabled(ctx)) }
    val scope = rememberCoroutineScope()

    SectionCard("Conversation") {
        var continuous by remember { mutableStateOf(VoicePrefs.continuous(ctx)) }
        Row(Modifier.fillMaxWidth().toggleRow(continuous) {
            continuous = it
            VoicePrefs.setContinuous(ctx,it)
        }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Listen again after each answer")
                Text("Off by default. Tap for each question. Turn on only in a quiet place because nearby speech can become a follow-up.", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = continuous, onCheckedChange = null)
        }
        HorizontalDivider()
        Text("Read aloud when I ask by voice", style = MaterialTheme.typography.titleMedium)
        Text("Choose which results ShieldLark reads automatically. For others, say “Read it aloud” after a message or alert. People nearby may hear the reply.", style = MaterialTheme.typography.bodySmall)
        for (group in app.vigil.security.voice.ReadingGroup.entries) {
            var enabled by remember(group) { mutableStateOf(VoicePrefs.readAloud(ctx, group)) }
            Row(Modifier.fillMaxWidth().toggleRow(enabled) {
                enabled = it
                VoicePrefs.setReadAloud(ctx, group, it)
            }, verticalAlignment = Alignment.CenterVertically) {
                Text(group.label, Modifier.weight(1f))
                Switch(checked = enabled, onCheckedChange = null)
            }
        }
        Text("Unlock your phone to hear private results. ShieldLark masks codes, long numbers and links.", style = MaterialTheme.typography.bodySmall)
        HorizontalDivider()
        Text("Wait this long after you stop talking")
        Text(raw("%.1f s".format(pause)), style = MaterialTheme.typography.labelMedium)
        Slider(pause, { pause = it }, valueRange = TurnAssembler.MIN_PAUSE_MS / 1000f..TurnAssembler.MAX_PAUSE_MS / 1000f,
            onValueChangeFinished = { VoicePrefs.setPauseMs(ctx, (pause * 1000).toLong()) },
            modifier = Modifier.semantics { contentDescription = tr("Wait this long after you stop talking") })
        Row(Modifier.fillMaxWidth().toggleRow(talkOver) { talkOver = it; VoicePrefs.setTalkOver(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Interrupt ShieldLark by talking")
                Text("Works best with headphones. On the speaker it depends on the phone. Tapping the orb always works.", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = talkOver, onCheckedChange = null)
        }
        Row(Modifier.fillMaxWidth().toggleRow(on) { on = it; ConversationMemory.setEnabled(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Remember what I tell ShieldLark")
                Text("Kept encrypted on this phone. Passwords, codes and card or ID numbers are not kept. Say \"forget that\" to remove the last thing. Teach an answer with \"when I say ..., say ...\".", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = on, onCheckedChange = null)
        }
        TextButton({ show = !show }) { Text(if (show) "Hide what ShieldLark remembers" else "See what ShieldLark remembers") }
        if (show) {
            OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), label = { Text("Search") }, singleLine = true)
            val found = remember(entries, query) { MemoryRules.search(entries, query) }
            if (found.isEmpty()) Text("Nothing saved.", style = MaterialTheme.typography.bodySmall)
            found.take(50).forEach { e ->
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Column(Modifier.weight(1f)) {
                        if (e.ask.isNotEmpty()) {
                            Text("When you ask:", style = MaterialTheme.typography.labelSmall)
                            Text(raw(e.ask), style = MaterialTheme.typography.bodySmall)
                        }
                        Text(raw(e.text), style = MaterialTheme.typography.bodyMedium)
                        Text(raw(PersonalAi.time(e.at)), style = MaterialTheme.typography.labelSmall)
                    }
                    TextButton({ scope.launch(Dispatchers.IO) { ConversationMemory.delete(ctx, listOf(e)) } }) { Text("Delete") }
                }
            }
            if (found.size > 50) Text("Search to find older entries.", style = MaterialTheme.typography.bodySmall)
            if (entries.isNotEmpty()) TextButton({ confirm = true }) { Text("Delete everything") }
        }
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text("Delete everything ShieldLark remembers?") },
        text = { Text("This cannot be undone.") },
        confirmButton = { TextButton({ confirm = false; scope.launch(Dispatchers.IO) { ConversationMemory.clear(ctx) } }) { Text("Delete everything") } },
        dismissButton = { TextButton({ confirm = false }) { Text("Cancel") } })
}
