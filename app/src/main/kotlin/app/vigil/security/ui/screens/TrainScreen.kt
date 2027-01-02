@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.vigil.security.ai.ConversationMemory
import app.vigil.security.ai.Remembered
import app.vigil.security.core.Feedback
import app.vigil.security.edition.Edition
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.train.FileTraining
import app.vigil.security.train.Library
import app.vigil.security.train.OwnerFiles
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.toggleRow
import app.vigil.security.voice.BackgroundListening
import app.vigil.security.voice.BackgroundPrefs
import app.vigil.security.voice.HomeTalk
import app.vigil.security.voice.neural.WakeTraining
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Train Vigil: the person's voice, their own examples of scams and real messages, and answers in their words. */
@Composable
fun TrainScreen() {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Train ShieldLark", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text("Choose what ShieldLark learns on this phone.", style = MaterialTheme.typography.bodySmall)
        val ctx = LocalContext.current.applicationContext
        FileLearning(ctx)
        SentFiles(ctx)
        if (Edition.FULL && WakeTraining.available(ctx)) VoiceTraining(ctx)
        if (Edition.FULL) OwnVoiceCard(ctx)
        ScamTraining(ctx)
        app.vigil.security.ui.SentExamples()
        AnswerTraining(ctx)
    }
}

/** Nearly every file can be chosen: what one really is, is read from the file, and phones often do not know a type. */
private val FILES = arrayOf("*/*")

@Composable
private fun FileLearning(ctx: Context) {
    val state by FileTraining.state.collectAsStateWithLifecycle()
    val lessons = Library.lessons.collectAsStateWithLifecycle().value.filter { it.from == 0L }
    LaunchedEffect(Unit) { withContext(Dispatchers.IO) { runCatching { Library.all(ctx) } } }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { FileTraining.start(ctx, it) }
    SectionCard("Learn from a file") {
        Text("Ask about a file by voice or chat. Labeled messages train scam checks. Question and answer pairs teach replies.", style = MaterialTheme.typography.bodySmall)
        Text("PDF, Word, Excel, PowerPoint, text, CSV, JSON, web pages, emails and photos of a page.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (state.busy) {
            Text(raw(tr("Reading:") + " " + state.reading + if (state.pages > 1) "  (${state.page}/${state.pages})" else ""), modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
            if (state.pages > 1) LinearProgressIndicator({ state.page / state.pages.toFloat() }, Modifier.fillMaxWidth()) else LinearProgressIndicator(Modifier.fillMaxWidth())
            TextButton({ FileTraining.stop() }) { Text("Stop") }
        } else Button({ runCatching { pick.launch(FILES) } }) { Text("Choose files") }
        for (f in state.waiting) {
            HorizontalDivider()
            Text(raw(f.name), fontWeight = FontWeight.Medium)
            Text(raw(f.text.trim().replace(Regex("\\s+"), " ").take(160)), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("What is in this file?", modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button({ FileTraining.choose(ctx, f, Library.As.KNOW) }) { Text("Something to know") }
                if (f.messages.isNotEmpty()) {
                    OutlinedButton({ FileTraining.choose(ctx, f, Library.As.SCAMS) }) { Text("Scam messages") }
                    OutlinedButton({ FileTraining.choose(ctx, f, Library.As.REAL) }) { Text("Real messages") }
                }
                TextButton({ FileTraining.choose(ctx, f, null) }) { Text("Cancel") }
            }
            if (f.messages.size > 1) Text(raw(tr("As messages, it counts as this many:") + " ${f.messages.size}"), style = MaterialTheme.typography.bodySmall)
        }
        if (state.learning.isNotEmpty()) Text(raw(tr("Learning...") + " " + state.learning), modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
        for (l in state.done) Text(raw((if (l.name.isEmpty()) "" else l.name + ": ") + l.text), modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium,
            color = if (l.good) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error)
        if (lessons.isNotEmpty()) {
            HorizontalDivider()
            Text(raw(tr("Files ShieldLark learned from:") + " ${lessons.size}"), fontWeight = FontWeight.Medium)
            for (l in lessons.reversed()) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(raw(l.name), style = MaterialTheme.typography.bodyMedium)
                    Text(raw(FileTraining.told(l)), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                TextButton({ FileTraining.forget(ctx, l) }) { Text("Forget") }
            }
        }
    }
}

/** What Vigil's makers sent. Shown on a paid plan. */
@Composable
private fun SentFiles(ctx: Context) {
    val license by app.vigil.security.license.Licensing.current.collectAsStateWithLifecycle()
    if (!remember(license) { OwnerFiles.included() }) return
    val state by OwnerFiles.state.collectAsStateWithLifecycle()
    val lessons = Library.lessons.collectAsStateWithLifecycle().value.filter { it.from != 0L }
    SectionCard("Files from ShieldLark") {
        Text("ShieldLark downloads signed learning files automatically. Your phone verifies and reads them locally, then reports whether it could read them.", style = MaterialTheme.typography.bodySmall)
        if (lessons.isEmpty() && !state.busy) Text("No files yet.", style = MaterialTheme.typography.bodyMedium)
        for (l in lessons.reversed()) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(raw(l.name), style = MaterialTheme.typography.bodyMedium)
                Text(raw(FileTraining.told(l)), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            TextButton({ OwnerFiles.remove(ctx, l) }) { Text("Remove") }
        }
        if (state.busy) { Text("Looking for new files...", modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium); LinearProgressIndicator(Modifier.fillMaxWidth()) }
        else if (state.text.isNotEmpty()) Text(raw(state.text), modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton({ OwnerFiles.checkNow(ctx) }, enabled = !state.busy) { Text("Check now") }
            if (state.removed > 0 && !state.busy) TextButton({ OwnerFiles.getBack(ctx) }) { Text("Get removed files back") }
        }
    }
}

private const val TIMES = 4

@Composable
private fun VoiceTraining(ctx: Context) {
    val scope = rememberCoroutineScope()
    var step by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    var trained by remember { mutableStateOf(WakeTraining.trained(ctx)) }
    fun go() {
        if (busy) return
        busy = true; message = ""
        scope.launch {
            // The microphone is wanted here, so waiting for "Hey Vigil" pauses.
            HomeTalk.stop()
            val was = BackgroundListening.running.value
            if (was) { BackgroundListening.hold(ctx, true); delay(700) }
            try {
                val clips = ArrayList<FloatArray>()
                for (i in 1..TIMES) {
                    step = i
                    val clip = withContext(Dispatchers.IO) { VoiceClip.record(2_400) }
                    if (clip == null) { message = tr("Another app is using the microphone. Try again when it has finished."); return@launch }
                    if (VoiceClip.silent(clip)) { message = tr("I did not hear anything that time. Hold the phone as you usually do, and start again."); return@launch }
                    clips += clip
                    step = 0
                    delay(500)
                }
                step = -1
                val r = withContext(Dispatchers.Default) { runCatching { WakeTraining.learn(ctx, clips) }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("WakeTraining", it) }.getOrNull() }
                clips.forEach { it.fill(0f) }
                trained = WakeTraining.trained(ctx)
                message = when {
                    r == null -> tr("That did not work. Try again.")
                    r.heard == r.of -> tr("Learned. I recognize all of them now.") + " " + tr("Before the training:") + " ${r.before}/${r.of}"
                    else -> tr("Learned, but I still miss some. Say it a little slower and train once more.") + " ${r.heard}/${r.of}"
                }
            } finally { step = 0; busy = false; if (was) BackgroundListening.hold(ctx, false) }
        }
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { if (it) go() else message = tr("Microphone access is off.") }
    SectionCard("Your \"Hey ShieldLark\"") {
        Text("Say \"Hey ShieldLark\" four times, the way you always say it. ShieldLark learns your voice and accent. The recordings are deleted right after.", style = MaterialTheme.typography.bodySmall)
        when {
            step > 0 -> Text(raw(tr("Say it now:") + " \"Hey ShieldLark\"  ($step/$TIMES)"), modifier = Modifier.announced(), style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
            step < 0 -> Text("Learning...", style = MaterialTheme.typography.titleMedium)
            busy -> Text("Good. Once more in a moment...", style = MaterialTheme.typography.titleMedium)
        }
        if (message.isNotEmpty()) Text(raw(message), modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button({ if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) go() else ask.launch(Manifest.permission.RECORD_AUDIO) }, enabled = !busy) {
                Text(if (trained) "Train again" else "Start") }
            if (trained && !busy) TextButton({ WakeTraining.forget(ctx); trained = false; message = "" }) { Text("Forget my voice") }
        }
    }
}

/** Vigil learns one voice and leaves out the television, noise and everybody else while the person talks with it. */
@Composable
internal fun OwnVoiceCard(ctx: Context) {
    val own = app.vigil.security.voice.neural.OwnVoice
    val scope = rememberCoroutineScope()
    val state by own.state.collectAsStateWithLifecycle()
    var known by remember { mutableStateOf(own.known(ctx)) }
    var on by remember { mutableStateOf(own.on(ctx)) }
    var left by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    LaunchedEffect(Unit) { own.refresh(ctx) }
    if (state == app.vigil.security.voice.neural.OwnVoice.State.Unsupported) return
    fun go() {
        if (busy) return
        busy = true; message = ""
        scope.launch {
            HomeTalk.stop()
            val was = BackgroundListening.running.value
            if (was) { BackgroundListening.hold(ctx, true); delay(700) }
            val clock = launch { for (i in OWN_SECONDS downTo 1) { left = i; delay(1_000) }; left = 0 }
            try {
                val read = withContext(Dispatchers.IO) { VoiceClip.record(OWN_SECONDS * 1_000) }
                clock.cancel(); left = -1
                if (read == null) { message = tr("Another app is using the microphone. Try again when it has finished."); return@launch }
                val ok = withContext(Dispatchers.Default) { runCatching { own.learn(ctx, read) }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("OwnVoice.learn", it) }.getOrDefault(false) }
                read.fill(0f)
                known = own.known(ctx); on = own.on(ctx)
                message = tr(if (ok) "Learned. From now on ShieldLark listens to you and leaves out the television, noise and other people." else
                    "That was not clear enough. Turn off the television, make sure nobody else is talking, hold the phone as you usually do and read the whole text.")
            } finally { clock.cancel(); left = 0; busy = false; if (was) BackgroundListening.hold(ctx, false) }
        }
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { if (it) go() else message = tr("Microphone access is off.") }
    SectionCard("Listen only to me") {
        Text("Help ShieldLark focus on your voice. It may still pick up other people or background noise.", style = MaterialTheme.typography.bodySmall)
        when (val s = state) {
            is app.vigil.security.voice.neural.OwnVoice.State.Getting -> {
                LinearProgressIndicator({ s.pct / 100f }, Modifier.fillMaxWidth())
                Text(raw(tr(if (s.waiting) "Waiting for the connection:" else "Downloading:") + " ${s.pct}%"), modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
                if (s.waiting) TextButton({ own.download(ctx, mobileData = true) }) { Text("Use mobile data now") }
            }
            app.vigil.security.voice.neural.OwnVoice.State.Ready -> {
                if (known) Row(Modifier.fillMaxWidth().toggleRow(on) { on = it; own.setOn(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
                    Text("Listen only to my voice", Modifier.weight(1f)); Switch(checked = on, onCheckedChange = null) }
                if (known && own.slow(ctx)) Text("Voice filtering is off because this phone could not keep up. Retrain to try again.", style = MaterialTheme.typography.bodySmall)
                if (left > 0) {
                    Text(raw(tr("Read this aloud:") + "  $left"), modifier = Modifier.announced(), style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
                    Text(OWN_TEXT, style = MaterialTheme.typography.titleMedium)
                } else if (left < 0) Text("Learning...", style = MaterialTheme.typography.titleMedium)
                else if (!known) Text("In a quiet room, read a short text aloud. It takes about fifteen seconds.", style = MaterialTheme.typography.bodySmall)
            }
            is app.vigil.security.voice.neural.OwnVoice.State.Failed -> Text(s.why, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
            else -> Text("ShieldLark needs two small voice models for this: one download of 107 MB, over Wi-Fi.", style = MaterialTheme.typography.bodySmall)
        }
        if (message.isNotEmpty()) Text(raw(message), modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (state == app.vigil.security.voice.neural.OwnVoice.State.Ready) {
                Button({ if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) go() else ask.launch(Manifest.permission.RECORD_AUDIO) }, enabled = !busy) {
                    Text(if (known) "Teach it again" else "Start") }
                if (known && !busy) TextButton({ own.forget(ctx); known = false; message = "" }) { Text("Forget my voice") }
            } else if (state !is app.vigil.security.voice.neural.OwnVoice.State.Getting) Button({ own.download(ctx, mobileData = false) }) { Text("Download") }
        }
        Text("Your voice pattern and a three-second sample stay encrypted on this phone. They are never sent or backed up. Voice filtering cannot prevent others from using ShieldLark.", style = MaterialTheme.typography.bodySmall)
        Text(raw("VoxLock (Apache 2.0) · WeSpeaker CAM++ (CC BY 4.0)"), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
private const val OWN_SECONDS = 15
private const val OWN_TEXT = "ShieldLark, this is my voice. Please listen to me, and leave out the television, the radio and everyone else in the room. I may talk softly in the evening, or quickly when I am busy. When I stop talking, it is your turn to answer."

@Composable
private fun ScamTraining(ctx: Context) {
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf("") }
    var verdict by remember { mutableStateOf("") }
    var all by remember { mutableStateOf(emptyList<app.vigil.security.core.FeedbackEntry>()) }
    var more by remember { mutableStateOf(false) }
    val count by Feedback.count.collectAsStateWithLifecycle()
    var personal by remember { mutableStateOf<app.vigil.security.core.PersonalModel?>(null) }
    LaunchedEffect(count) {
        all = withContext(Dispatchers.IO) { runCatching { Feedback.examples().reversed() }.getOrDefault(emptyList()) }
        personal = withContext(Dispatchers.Default) { runCatching { Feedback.personalModel() }.getOrNull() }
    }
    var marked by remember { mutableStateOf<Pair<Int, String>?>(null) }
    fun mark(label: Int) = scope.launch {
        val words = text.trim()
        val saved = withContext(Dispatchers.IO) { runCatching { Feedback.report(label, "TRAIN", "", words, 0f) }.isSuccess }
        if (!saved) {
            verdict = tr("Could not save this example. Please try again.")
            return@launch
        }
        verdict = tr(if (label == 1) "Saved as a scam example." else "Saved as a routine example.")
        text = ""; marked = label to words
    }
    SectionCard("Scam or real?") {
        Text("Mark examples to teach ShieldLark on this phone. Forget an example to remove its influence.", style = MaterialTheme.typography.bodySmall)
        personal?.let { model ->
            Text("On-device learning", fontWeight = FontWeight.SemiBold)
            Text(raw("${model.real} routine · ${model.scams} scam examples"), style = MaterialTheme.typography.bodySmall)
            when {
                model.active -> Text(raw("${model.rules} learned phrases active · 4 of 4 checks passed · ${model.width} words per pattern"))
                minOf(model.real, model.scams) < 5 -> Text("Add at least five distinct examples of each kind. ShieldLark tests new patterns before using them.")
                else -> Text("Still learning. The patterns need more consistent examples before they can affect warnings.")
            }
        }
        OutlinedTextField(text, { text = it.take(8_000); verdict = ""; marked = null }, Modifier.fillMaxWidth(), minLines = 3, maxLines = 8, label = { Text("Message or email") })
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val ready = text.trim().length >= 15
            Button({ mark(1) }, enabled = ready) { Text("This is a scam") }
            OutlinedButton({ mark(0) }, enabled = ready) { Text("This is real") }
            TextButton({ scope.launch {
                verdict = withContext(Dispatchers.Default) {
                    val own = runCatching { Feedback.override("", text) }.getOrNull()
                    val result = runCatching { ScamAnalyzer.analyze(ctx, text) }.getOrNull()
                    when {
                        own == 1 -> tr("This resembles a message you marked as a scam.")
                        result == null -> tr("I could not check this message.")
                        result.isScam || result.overridesSender -> listOf(result.summary, result.evidence.firstOrNull()).filterNotNull().joinToString(" ")
                        own == 0 -> tr("This resembles an example you marked real. The sender is still unverified.")
                        else -> result.summary
                    }
                }
            } }, enabled = ready) { Text("What would ShieldLark say?") }
        }
        if (verdict.isNotEmpty()) Text(raw(verdict), modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
        marked?.let { (label, words) -> app.vigil.security.ui.HelpVigilLearn(label, "TRAIN", words) }
        if (all.isNotEmpty()) {
            HorizontalDivider()
            Text(raw(tr("Examples you taught:") + " ${all.size}"), fontWeight = FontWeight.Medium)
            for (e in if (more) all else all.take(3)) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(if (e.label == 1) "Scam" else "Real", style = MaterialTheme.typography.labelMedium, color = if (e.label == 1) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
                    Text(raw(e.text.take(120)), style = MaterialTheme.typography.bodySmall)
                }
                TextButton({ scope.launch { withContext(Dispatchers.IO) { runCatching { Feedback.forget(e) } } } }) { Text("Forget") }
            }
            if (all.size > 3) TextButton({ more = !more }) { Text(if (more) "Show fewer" else "Show all") }
            var ready by remember { mutableStateOf("") }
            TextButton({ scope.launch { ready = withContext(Dispatchers.IO) { runCatching { Feedback.exportTsv(app.vigil.security.ai.phone.PhoneSources.names(ctx)) }.getOrDefault("") } } }) { Text("Prepare for training") }
            if (ready.isNotEmpty()) {
                Text("Review all examples before sharing. ShieldLark removed recognized names, numbers, addresses and links. Personal details may remain.", style = MaterialTheme.typography.bodySmall)
                val pages = remember(ready) { ready.chunked(1500) }
                var page by remember(ready) { mutableIntStateOf(0) }
                if (pages.size > 1) {
                    Text("Sharing sends all ${pages.size} pages.", style = MaterialTheme.typography.bodySmall)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        TextButton({ if (page > 0) page-- }, enabled = page > 0) { Text("Previous") }
                        Text("${page + 1} / ${pages.size}", modifier = Modifier.announced())
                        TextButton({ if (page < pages.lastIndex) page++ }, enabled = page < pages.lastIndex) { Text("Next") }
                    }
                }
                Text(raw(pages[page]), style = MaterialTheme.typography.bodySmall)
                OutlinedButton({ runCatching { ctx.startActivity(android.content.Intent.createChooser(android.content.Intent(android.content.Intent.ACTION_SEND).setType("text/plain").putExtra(android.content.Intent.EXTRA_TEXT, ready), null).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)) } }) { Text("Share these examples") }
            }
        }
    }
}

@Composable
private fun AnswerTraining(ctx: Context) {
    var ask by remember { mutableStateOf("") }
    var say by remember { mutableStateOf("") }
    var note by remember { mutableStateOf("") }
    val changes by ConversationMemory.changes.collectAsStateWithLifecycle()
    var taught by remember { mutableStateOf(emptyList<Remembered>()) }
    LaunchedEffect(changes) { taught = withContext(Dispatchers.IO) { ConversationMemory.all(ctx).filter { it.ask.isNotEmpty() }.reversed() } }
    val scope = rememberCoroutineScope()
    SectionCard("Answers in your words") {
        Text("When you say this, ShieldLark answers exactly that. You can also teach it by voice: \"When I say good night, say sleep well, boss.\"", style = MaterialTheme.typography.bodySmall)
        OutlinedTextField(ask, { ask = it.take(200); note = "" }, Modifier.fillMaxWidth(), label = { Text("When I say") }, singleLine = true)
        OutlinedTextField(say, { say = it.take(600); note = "" }, Modifier.fillMaxWidth(), label = { Text("ShieldLark says") })
        Button({ scope.launch {
            val ok = withContext(Dispatchers.IO) { ConversationMemory.teach(ctx, ask.trim(), say.trim()) }
            note = tr(if (ok) "Learned." else "I did not keep that. I never keep passwords, codes or card and ID numbers.")
            if (ok) { ask = ""; say = "" }
        } }, enabled = ask.isNotBlank() && say.isNotBlank()) { Text("Teach") }
        if (note.isNotEmpty()) Text(raw(note), modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
        for (t in taught.take(30)) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(raw(t.ask), style = MaterialTheme.typography.bodyMedium)
                Text(raw(t.text), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            TextButton({ scope.launch { withContext(Dispatchers.IO) { ConversationMemory.delete(ctx, listOf(t)) } } }) { Text("Forget") }
        }
    }
}
