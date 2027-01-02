@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui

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
import app.vigil.security.BuildConfig
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.ml.MessageModel
import app.vigil.security.train.SharedExample
import app.vigil.security.train.ExampleRules
import app.vigil.security.train.ExampleRules.Outcome
import app.vigil.security.train.ExampleShare
import app.vigil.security.train.SentExample
import java.text.DateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.launch

/** Every sentence here, for the translators and for the test that reads them. */
internal object HelpWords {
    const val OFFER = "Help ShieldLark learn"
    const val SENT_BEFORE = "Sent to ShieldLark's makers. Thank you."
    const val WHAT = "ShieldLark's makers use real messages to teach ShieldLark. If you want, you can send them this one. This is exactly what will be sent:"
    const val EDIT = "Read it and change anything you like"
    const val REMOVED = "ShieldLark took out names, phone numbers and addresses it recognized, and shortened links to the name of the site. Something personal can still be in the text, so please check it."
    const val ALSO = "Sent with it: scam or safe, whether it was a text, chat, email or call, the language, and the version of ShieldLark. Your name, your number and the sender are not sent."
    const val KEPT = "ShieldLark's server checks that a phone with a plan is sending, but does not keep which one. A person at ShieldLark may read the text. If nobody uses it, it is deleted after 180 days."
    const val BACK = "You can take it back later in Train ShieldLark, on this phone, as long as ShieldLark stays installed."
    const val AS_SCAM = "You marked it as a scam."
    const val AS_SAFE = "You marked it as safe."
    const val SEND = "Send this text"
    const val NO = "Don't send"
    const val AGAIN = "Try again"
    const val SENDING = "Sending..."
    const val LIMIT = "You have sent enough examples for today. Nothing was sent. Thank you."
    const val REFUSED = "It could not be sent. Nothing was kept by ShieldLark's makers."
    const val OFFLINE = "There is no connection to ShieldLark's server. Nothing was sent."
    const val UNSURE = "The connection stopped, so ShieldLark does not know if it arrived. You can try again, or take it back in Train ShieldLark."
    const val LIST = "Examples you sent"
    const val LIST_ABOUT = "You sent these to ShieldLark's makers. If you take one back, it is deleted from their server."
    const val NOT_SURE = "ShieldLark does not know if this one arrived."
    const val TAKE_BACK = "Take back"
    const val GONE = "Taken back. It is deleted from ShieldLark's server. Its daily backups lose it within about two weeks."
    const val NOT_GONE = "ShieldLark's server could not be reached, so it is not deleted yet. Try again later."
    val ALL = listOf(OFFER, SENT_BEFORE, WHAT, EDIT, REMOVED, ALSO, KEPT, BACK, AS_SCAM, AS_SAFE, SEND, NO, AGAIN, SENDING, LIMIT, REFUSED, OFFLINE, UNSURE, LIST, LIST_ABOUT, NOT_SURE, TAKE_BACK, GONE, NOT_GONE)
}

/** Shown after a person marked a message. Nothing opens by itself, and nothing is sent before the button in the dialog. */
@Composable
internal fun HelpVigilLearn(label: Int, kind: String, message: String) {
    if (!ExampleShare.IN_THIS_EDITION || message.isBlank()) return
    val ctx = LocalContext.current
    if (!remember { ExampleShare.offered(ctx) }) return
    HelpOffer(label, kind, message)
}

/** The window around the question. A test on the computer uses a plain one, because a simulated Android can't draw a text box in a dialog. */
internal typealias Frame = @Composable (leave: () -> Unit, text: @Composable () -> Unit, yes: @Composable () -> Unit, no: @Composable () -> Unit) -> Unit
private val Window: Frame = { leave, text, yes, no -> AlertDialog(leave, yes, dismissButton = no, title = { Text(HelpWords.OFFER) }, text = text) }

@Composable
internal fun HelpOffer(label: Int, kind: String, message: String, frame: Frame = Window) {
    var open by remember(message, label) { mutableStateOf(false) }
    var sent by remember(message, label) { mutableStateOf(false) }
    if (sent) Text(HelpWords.SENT_BEFORE, Modifier.announced(), style = MaterialTheme.typography.bodySmall)
    else TextButton({ open = true }) { Text(HelpWords.OFFER) }
    if (open) HelpDialog(label, kind, message, frame, close = { open = false }) { sent = true; open = false }
}

@Composable
private fun HelpDialog(label: Int, kind: String, message: String, frame: Frame, close: () -> Unit, done: () -> Unit) {
    val ctx = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf("") }
    // Kept after an uncertain try, so that trying again can never make a second copy.
    var tried by remember { mutableStateOf<SharedExample?>(null) }
    LaunchedEffect(Unit) { text = runCatching { ExampleShare.suggestion(ctx, message) }.getOrDefault("") }
    fun send() {
        val e = tried ?: ExampleRules.make(label, kind, text.orEmpty(), Locale.getDefault().language, MessageModel.version, BuildConfig.VERSION_CODE) ?: return
        busy = true; note = ""
        scope.launch {
            val r = ExampleShare.send(ctx, e)
            busy = false
            tried = if (r == Outcome.UNSURE) e else null
            when (r) { Outcome.SENT -> done(); Outcome.LIMIT -> note = HelpWords.LIMIT; Outcome.REFUSED -> note = HelpWords.REFUSED; Outcome.OFFLINE -> note = HelpWords.OFFLINE; Outcome.UNSURE -> note = HelpWords.UNSURE }
        }
    }
    frame(
        { if (!busy) close() },
        {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(HelpWords.WHAT, style = MaterialTheme.typography.bodyMedium)
                val now = text
                if (now == null) LinearProgressIndicator(Modifier.fillMaxWidth())
                else OutlinedTextField(now, { text = it.take(ExampleRules.MAX_TEXT) }, Modifier.fillMaxWidth(), enabled = !busy && tried == null, minLines = 3, maxLines = 10, label = { Text(HelpWords.EDIT) })
                Text(if (label == 1) HelpWords.AS_SCAM else HelpWords.AS_SAFE, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                for (t in listOf(HelpWords.REMOVED, HelpWords.ALSO, HelpWords.KEPT, HelpWords.BACK)) Text(t, style = MaterialTheme.typography.bodySmall)
                if (busy) Text(HelpWords.SENDING, Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
                if (note.isNotEmpty()) Text(note, Modifier.announced(), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
            }
        },
        { Button({ send() }, enabled = !busy && !text.isNullOrBlank()) { Text(if (tried != null) HelpWords.AGAIN else HelpWords.SEND) } },
        { TextButton(close, enabled = !busy) { Text(if (tried != null) "Close" else HelpWords.NO) } },
    )
}

/** What this phone sent, for as long as it can be taken back. Also shown when a plan has ended. */
@Composable
internal fun SentExamples() {
    if (!ExampleShare.IN_THIS_EDITION) return
    val ctx = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val all by ExampleShare.sent.collectAsState()
    var more by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf<String?>(null) }
    var note by remember { mutableStateOf("") }
    LaunchedEffect(Unit) { ExampleShare.load(ctx) }
    if (all.isEmpty() && note.isEmpty()) return
    fun back(s: SentExample) { busy = s.id; note = ""; scope.launch { note = if (ExampleShare.takeBack(ctx, s)) HelpWords.GONE else HelpWords.NOT_GONE; busy = null } }
    SectionCard(HelpWords.LIST) {
        if (all.isNotEmpty()) Text(HelpWords.LIST_ABOUT, style = MaterialTheme.typography.bodySmall)
        for (s in all.reversed().let { if (more) it else it.take(3) }) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(raw(tr(if (s.label == 1) "Scam" else "Real") + " · " + DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(s.at))), style = MaterialTheme.typography.labelMedium)
                Text(raw(s.text), style = MaterialTheme.typography.bodySmall)
                if (!s.sure) Text(HelpWords.NOT_SURE, style = MaterialTheme.typography.bodySmall)
            }
            TextButton({ back(s) }, enabled = busy == null) { Text(HelpWords.TAKE_BACK) }
        }
        if (all.size > 3) TextButton({ more = !more }) { Text(if (more) "Show fewer" else "Show all") }
        if (note.isNotEmpty()) Text(note, Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
    }
}
