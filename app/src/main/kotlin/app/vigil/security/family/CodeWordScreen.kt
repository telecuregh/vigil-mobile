@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package app.vigil.security.family

import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.parental.ParentalRecovery
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.SettingsGate
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Check a word anybody can; change it only behind the phone's lock, so a stranger holding the phone cannot set a new one. */
@Composable
fun CodeWordScreen(onBack: () -> Unit) {
    val here = LocalContext.current
    val ctx = here.applicationContext
    val scope = rememberCoroutineScope()
    var refused by remember { mutableStateOf("") }
    var record by remember { mutableStateOf<CodeWordRecord?>(null) }
    var ready by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf(false) }
    suspend fun load() { record = withContext(Dispatchers.IO) { CodeWord.read(ctx) }; ready = true }
    LaunchedEffect(Unit) { load() }
    /** Only the owner replaces a word that is there. SettingsGate alone asks nothing on a phone without a trusted-user profile. */
    fun edit() {
        if (record == null) { editing = true; return }
        var c: Context? = here
        while (c is ContextWrapper && c !is FragmentActivity) c = c.baseContext
        (c as? FragmentActivity)?.let { ParentalRecovery.confirmScreenLock(it, "Change the family code word", onOk = { refused = ""; editing = true }, onFail = { why -> refused = why }) }
    }
    Scaffold(topBar = { TopAppBar(colors = app.vigil.security.ui.securityBarColors(), title = { Text("Family code word", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold) },
        navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, contentDescription = "Back") } }) }) { pad ->
        Column(Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("A voice can be copied. A word only your family knows cannot. When a call sounds like someone you love and asks for money or a code, ask for the word.")
            if (!ready) LinearProgressIndicator(Modifier.fillMaxWidth())
            else {
                record?.let { Checking(it) { said -> withContext(Dispatchers.Default) { CodeWord.check(ctx, said) } } }
                if (refused.isNotEmpty()) Text(refused, Modifier.announced(), color = MaterialTheme.colorScheme.error)
                if (!editing) Button({ edit() }) { Text(if (record == null) "Set a code word" else "Change or remove it") }
                else SettingsGate { Editing(record != null,
                    save = { word, hint -> val ok = withContext(Dispatchers.Default) { CodeWord.set(ctx, word, hint) }; load(); if (ok) editing = false; ok },
                    remove = { scope.launch { withContext(Dispatchers.IO) { CodeWord.remove(ctx) }; load(); editing = false } }) }
            }
            Text("ShieldLark keeps a scrambled form of the word, sealed on this phone. It cannot show you the word again, and it never gives it to the assistant or anyone else. Tell your family the word in person.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
internal fun Checking(r: CodeWordRecord, check: suspend (String) -> CodeWordRules.Result?) {
    val scope = rememberCoroutineScope()
    var said by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var answer by remember { mutableStateOf<CodeWordRules.Result?>(null) }
    SectionCard("Check the word they said") {
        if (r.hint.isNotBlank()) Text(raw(tr("Your hint:") + " " + r.hint), style = MaterialTheme.typography.bodySmall)
        OutlinedTextField(said, { said = it.take(80); answer = null }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("The word they said") })
        Button({ busy = true; scope.launch { answer = check(said); said = ""; busy = false } }, enabled = said.isNotBlank() && !busy) { Text("Check") }
        when (val a = answer) {
            CodeWordRules.Result.Match -> Text("That is the word. Still call back on the number you saved before you send money.", Modifier.announced(), fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.primary)
            is CodeWordRules.Result.Miss -> Text("That is not the word. Do not send money or a code. Hang up and call the number you saved.", Modifier.announced(), fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.error)
            is CodeWordRules.Result.Wait -> Text("Too many wrong words. Wait ten minutes. Until then, hang up and call the number you saved.", Modifier.announced(), color = MaterialTheme.colorScheme.error)
            null -> Unit
        }
    }
}

@Composable
private fun Editing(exists: Boolean, save: suspend (String, String) -> Boolean, remove: () -> Unit) {
    val scope = rememberCoroutineScope()
    var word by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    var hint by remember { mutableStateOf("") }
    var wrong by remember { mutableStateOf("") }
    val hidden = KeyboardOptions(keyboardType = KeyboardType.Password)
    SectionCard(if (exists) "New code word" else "Set a code word") {
        Text("Two everyday words that do not belong together work well. Leave out names, birthdays and anything you have posted.", style = MaterialTheme.typography.bodySmall)
        OutlinedTextField(word, { word = it.take(80); wrong = "" }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Code word") }, visualTransformation = PasswordVisualTransformation(), keyboardOptions = hidden)
        OutlinedTextField(again, { again = it.take(80); wrong = "" }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("The same again") }, visualTransformation = PasswordVisualTransformation(), keyboardOptions = hidden)
        OutlinedTextField(hint, { hint = it.take(80); wrong = "" }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("A hint for you (optional)") })
        if (wrong.isNotEmpty()) Text(wrong, Modifier.announced(), color = MaterialTheme.colorScheme.error)
        Button({
            wrong = when {
                CodeWordRules.problem(word) == CodeWordRules.Problem.SHORT -> "Use at least six letters."
                CodeWordRules.problem(word) == CodeWordRules.Problem.COMMON -> "That one is easy to guess. Choose another."
                CodeWordRules.problem(word) == CodeWordRules.Problem.NUMBERS -> "Use words, not only numbers."
                CodeWordRules.plain(word) != CodeWordRules.plain(again) -> "The two are not the same."
                CodeWordRules.hintLeaks(hint, word) -> "The hint gives the word away."
                else -> ""
            }
            if (wrong.isEmpty()) scope.launch { if (!save(word, hint)) wrong = "It could not be saved on this phone." }
        }, enabled = word.isNotBlank()) { Text("Save") }
        if (exists) TextButton(remove) { Text("Remove the code word") }
    }
}
