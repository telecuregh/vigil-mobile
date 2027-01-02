package app.vigil.security.ui.screens

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.ai.*
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.ui.choiceRow
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.theme.readable
import androidx.compose.ui.graphics.Color
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** AI settings: which model, getting it, removing it, and how fast it is on this phone. */
@Composable
internal fun AssistantAiSettings(onClose: () -> Unit) {
    val ctx = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val state by LocalLlm.state.collectAsState()
    val running by LocalLlm.running.collectAsState()
    var choice by remember { mutableStateOf(LocalLlm.choice(ctx)) }
    // Bumped after anything that changes what is on the phone, so the file checks below are read again.
    var changed by remember { mutableIntStateOf(0) }
    var report by remember { mutableStateOf("") }
    var testing by remember { mutableStateOf(false) }
    val bundled = remember { LocalLlm.bundled(ctx) }
    LaunchedEffect(Unit) { withContext(Dispatchers.IO) { LocalLlm.refresh(ctx) } }
    fun act(block: (Context) -> Unit) { scope.launch { withContext(Dispatchers.IO) { block(ctx) }; changed++ } }
    val wanted = remember(choice, changed, state) { LocalLlm.wanted(ctx) }
    val active = remember(choice, changed, state) { LocalLlm.active(ctx) }
    // Everything that takes up room, whatever is chosen: it can always be removed.
    val stored = remember(choice, changed, state) { AiModels.ALL.filter { LocalLlm.onDisk(ctx, it) } }

    AlertDialog(onDismissRequest = onClose, confirmButton = { TextButton(onClose) { Text("Done") } },
        title = { Text("Personal AI settings") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("The AI runs on this phone. Your questions and the words on your screen leave it only if you turn on the separate advanced brain.", style = MaterialTheme.typography.bodySmall)
                OwnPromptCard()
                var think by remember { mutableStateOf(app.vigil.security.ai.Thoughts.on(ctx)) }
                Row(Modifier.fillMaxWidth().toggleRow(think) { think = it; app.vigil.security.ai.Thoughts.setOn(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Think before answering", fontWeight = FontWeight.SemiBold)
                        Text("Shows what ShieldLark thinks about your question before it writes. Answers start a few seconds later. Needs Smart or Max. Spoken talk stays quick, without it.", style = MaterialTheme.typography.bodySmall)
                    }
                    Switch(checked = think, onCheckedChange = null)
                }
                HorizontalDivider()
                // Max is offered only where the phone has the memory for it.
                AiChoice.entries.filter { it != AiChoice.MAX || AiTier.runs(AiModels.MAX, remember { LocalLlm.phone(ctx) }) }.forEach { option ->
                    val model = remember { AiTier.modelFor(option, LocalLlm.phone(ctx)) }
                    val possible = option == AiChoice.OFF || model != null
                    Row(Modifier.fillMaxWidth().choiceRow(choice == option, possible && !testing) {
                        choice = option
                        report = ""
                        act { LocalLlm.choose(it, option) }
                    }, verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = choice == option, onClick = null, enabled = possible)
                        Column(Modifier.padding(start = 8.dp).weight(1f)) {
                            Text(when (option) { AiChoice.MAX -> "Max"; AiChoice.SMART -> "Smart (default)"; AiChoice.FAST -> "Fast"; AiChoice.OFF -> "Off" }, fontWeight = FontWeight.SemiBold)
                            Text(when {
                                option == AiChoice.OFF -> "ShieldLark's guides and tools still work."
                                model == null -> "This phone does not have enough memory."
                                else -> "${model.name} · download ${model.sizeText} · uses up to ${model.roomText} of storage"
                            }, style = MaterialTheme.typography.bodySmall)
                            if (option == AiChoice.SMART && app.vigil.security.edition.Edition.FULL && model == AiModels.SMART) Text("Downloads by itself on Wi-Fi.", style = MaterialTheme.typography.bodySmall)
                            if (option == AiChoice.MAX) Text("The most capable, for longer tasks. Slower, and uses more battery. If it cannot run, Smart answers instead.", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                when (val s = state) {
                    is LocalLlm.State.Downloading -> {
                        LinearProgressIndicator(progress = { s.pct / 100f }, Modifier.fillMaxWidth())
                        Text(if (s.checking) "Checking the file… ${s.pct}%" else "Downloading… ${s.pct}%", style = MaterialTheme.typography.bodySmall)
                        TextButton({ act { LocalLlm.pause(it) } }) { Text("Pause") }
                    }
                    is LocalLlm.State.Waiting -> {
                        Text(if (s.wifi) "Waiting for Wi-Fi · ${s.pct}% downloaded" else "Waiting to continue · ${s.pct}% downloaded", style = MaterialTheme.typography.bodySmall)
                        TextButton({ act { LocalLlm.pause(it) } }) { Text("Pause") }
                        if (s.wifi) TextButton({ act { LocalLlm.download(it, mobileData = true) } }) { Text("Use mobile data") }
                    }
                    is LocalLlm.State.Unsupported -> Text("This phone can't run the on-device AI. ShieldLark's guides and tools still work.", style = MaterialTheme.typography.bodySmall)
                    is LocalLlm.State.Off -> {}
                    else -> {
                        if (s is LocalLlm.State.Failed) Text(s.why, color = Color(0xFFC62828).readable(), style = MaterialTheme.typography.bodySmall)
                        wanted?.let { model ->
                            if (LocalLlm.has(ctx, model)) {
                                if (s is LocalLlm.State.Failed) TextButton({ act { LocalLlm.download(it) } }) { Text("Try again") }
                            } else {
                                if (bundled) Button({ act { LocalLlm.prepare(it) } }) { Text("Enable offline chat") }
                                Button({ act { LocalLlm.download(it) } }) { Text(if (LocalLlm.partial(ctx) > 0) "Resume download on Wi-Fi" else "Download ${model.sizeText} on Wi-Fi") }
                                TextButton({ act { LocalLlm.download(it, mobileData = true) } }) { Text("Use mobile data") }
                            }
                        }
                    }
                }
                stored.forEach { model ->
                    if (LocalLlm.has(ctx, model)) Text("Installed: ${model.name}", color = Color(0xFF2E7D32).readable(), style = MaterialTheme.typography.bodySmall)
                    TextButton({ act { LocalLlm.remove(it, model) } }, enabled = !testing) { Text("Remove ${model.name} (frees ${model.sizeText})") }
                }
                if (AiModels.OLD in stored && choice != AiChoice.OFF) Text(when {
                    wanted == null -> "The older model stays in use on this phone."
                    wanted == AiModels.FAST -> "The older model is kept to check messages. The Fast model only chats."
                    else -> "The older model stays in use until the new one is downloaded and has answered a test question."
                }, style = MaterialTheme.typography.bodySmall)
                running?.let { r ->
                    Text("Loaded now: ${r.model.name} on the ${if (r.backend == BackendMemory.GPU) "graphics chip" else "processor"}", style = MaterialTheme.typography.bodySmall)
                }
                if (remember(changed, running) { LocalLlm.onlyProcessor(ctx) }) {
                    Text("The graphics chip did not work with this model, so the slower processor is used.", style = MaterialTheme.typography.bodySmall)
                    TextButton({ act { LocalLlm.tryGraphicsAgain(it) } }) { Text("Try the graphics chip again") }
                }
                if (active != null) {
                    HorizontalDivider()
                    Text("Speed on this phone", fontWeight = FontWeight.SemiBold)
                    Button({
                        testing = true
                        report = ""
                        scope.launch {
                            report = withContext(Dispatchers.IO) { AiBenchmark.run(ctx)?.text() ?: LocalLlm.whyNot(ctx) }
                            testing = false
                            changed++
                        }
                    }, enabled = !testing) { Text(if (testing) "Testing… this takes a minute or two" else "Run the speed test") }
                    if (report.isNotEmpty()) SelectionContainer { Text(raw(report), style = MaterialTheme.typography.bodySmall) }
                }
            }
        })
}
