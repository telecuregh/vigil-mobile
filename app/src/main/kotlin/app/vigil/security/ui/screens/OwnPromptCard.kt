package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.ai.OwnPrompt
import app.vigil.security.i18n.Text
import app.vigil.security.ui.announced
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Where the owner writes what Vigil's AI should always do. */
@Composable
internal fun OwnPromptCard() {
    val ctx = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var saved by remember { mutableStateOf<String?>(null) }
    var text by remember { mutableStateOf("") }
    var note by remember { mutableStateOf("") }
    LaunchedEffect(Unit) { val t = withContext(Dispatchers.IO) { OwnPrompt.text(ctx) }; saved = t; text = t }
    fun save(t: String) { scope.launch {
        val ok = withContext(Dispatchers.IO) { OwnPrompt.save(ctx, t) }
        if (ok) { saved = t.trim(); text = t.trim() }
        note = if (!ok) "I could not save that." else if (t.isBlank()) "Your prompt is cleared." else "Saved. ShieldLark follows it from the next question."
    } }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Your prompt for ShieldLark", fontWeight = FontWeight.SemiBold)
        Text("Write who ShieldLark should be and how it should answer. It follows this in every conversation and when it answers from your email. It stays on this phone.", style = MaterialTheme.typography.bodySmall)
        OutlinedTextField(text, { text = it.take(OwnPrompt.MAX); note = "" }, Modifier.fillMaxWidth(), minLines = 4, maxLines = 10, label = { Text("Your prompt") },
            placeholder = { Text("Call me Sam. Be direct and detailed. I am a penetration tester, so use technical terms.") }, enabled = saved != null)
        androidx.compose.material3.Text("${text.length} / ${OwnPrompt.MAX}", style = MaterialTheme.typography.labelSmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button({ save(text) }, enabled = saved != null && text.trim() != saved) { Text("Save") }
            if (saved != null && saved != OwnPrompt.STANDARD) OutlinedButton({ save(OwnPrompt.STANDARD) }) { Text("Standard") }
            if (!saved.isNullOrEmpty()) OutlinedButton({ save("") }) { Text("Clear") }
        }
        if (note.isNotEmpty()) Text(note, Modifier.announced(), style = MaterialTheme.typography.bodySmall)
        Text("You can also say: “From now on, always answer in short sentences.” The Fast model has little room and follows only the first 600 characters. Scam checks do not use your prompt.", style = MaterialTheme.typography.bodySmall)
    }
}
