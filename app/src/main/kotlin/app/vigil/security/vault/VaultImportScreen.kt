package app.vigil.security.vault

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

/** Brings logins over from another password manager's CSV file. Shown only while the vault is unlocked. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultImportScreen(onBack: () -> Unit = {}) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val unlocked by VaultStore.unlocked.collectAsState()
    // Plain remember on purpose: the contents of the file must never be written to Android's saved state.
    var file by remember { mutableStateOf<Uri?>(null) }
    var text by remember { mutableStateOf<String?>(null) }
    var parsed by remember { mutableStateOf<VaultImport.Parsed?>(null) }
    var fresh by remember { mutableStateOf<List<VaultImport.Entry>>(emptyList()) }
    var error by remember { mutableStateOf<String?>(null) }
    var maybeKeeper by remember { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }
    var added by remember { mutableStateOf<Int?>(null) }
    var deleted by remember { mutableStateOf<Boolean?>(null) }

    BackHandler { onBack() }
    LaunchedEffect(unlocked) { if (!unlocked) { text = null; parsed = null; fresh = emptyList() } }

    fun read(content: String, keeper: Boolean) {
        working = true; error = null; maybeKeeper = false
        scope.launch {
            val r = withContext(Dispatchers.Default) { VaultImport.parse(content, keeper) }
            when (r) {
                is VaultImport.Parsed -> {
                    fresh = withContext(Dispatchers.Default) { VaultImportStore.fresh(r.entries, VaultStore.items.value) }
                    parsed = r; text = null
                }
                is VaultImport.Failed -> {
                    text = null
                    error = when (r.problem) {
                        VaultImport.Problem.EMPTY -> "That file is empty."
                        VaultImport.Problem.BROKEN_QUOTES -> "That file is damaged: a quotation mark is never closed, so passwords could end up in the wrong place. Export it again and don't open it in a spreadsheet first."
                        VaultImport.Problem.TOO_MANY_ROWS -> "That file has more than ${VaultImport.MAX_ROWS} rows. Split it and import the parts."
                        VaultImport.Problem.NOT_RECOGNIZED -> "ShieldLark can't tell which column holds the passwords. Choose the CSV file your password manager made."
                    }
                    if (r.problem == VaultImport.Problem.NOT_RECOGNIZED && !keeper) { text = content; maybeKeeper = true }
                }
            }
            working = false
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        file = uri; parsed = null; added = null; deleted = null; error = null; working = true
        scope.launch {
            val content = withContext(Dispatchers.IO) { VaultImportStore.readText(ctx, uri) }
            working = false
            if (content == null) error = "ShieldLark could not read that file. It must be a CSV text file of up to 10 MB."
            else read(content, false)
        }
    }

    Scaffold(topBar = { TopAppBar(colors = app.vigil.security.ui.securityBarColors(), title = { Text("Import passwords", modifier = Modifier.asHeading()) }, navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") } }) }) { pad ->
        Column(Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            val done = added
            val p = parsed
            when {
                !unlocked && done == null -> SectionCard("Your vault is locked") { Text("Unlock the vault, then choose the file again."); Button(onClick = onBack) { Text("Back to the vault") } }
                done != null -> {
                    SectionCard("$done added to your vault") {
                        if (p != null) p.notCarried.takeIf { it.isNotEmpty() }?.let { Text("Not brought over, because ShieldLark has no place for it: ${it.joinToString(", ")}.") }
                    }
                    SectionCard("Now delete the file") {
                        Text("It holds your passwords as plain text. Anyone or any app that can open it can read them.", fontWeight = FontWeight.Bold)
                        when (deleted) {
                            true -> Text("The file was deleted. Check your trash, your computer and any cloud folder or email for other copies.")
                            false -> Text("ShieldLark could not delete it. Open your Files app, delete it there, and empty the trash.", color = MaterialTheme.colorScheme.error)
                            null -> Button(onClick = { file?.let { u -> scope.launch { deleted = withContext(Dispatchers.IO) { VaultImportStore.deleteFile(ctx, u) } } } }) { Text("Delete the file") }
                        }
                        Text("ShieldLark keeps no copy of it.")
                    }
                    OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) { Text("Done") }
                }
                p != null -> {
                    SectionCard(if (p.source == VaultImport.Source.OTHER) "Ready to import" else "From ${p.source.label}") {
                        val n = fresh.groupingBy { it.kind }.eachCount()
                        listOf(VaultImport.Kind.LOGIN to "logins", VaultImport.Kind.CARD to "cards", VaultImport.Kind.NOTE to "notes").forEach { (k, name) -> n[k]?.let { Bullet("New $name: $it") } }
                        if (fresh.isEmpty()) Text("There is nothing new in this file.")
                        (p.entries.size - fresh.size).takeIf { it > 0 }?.let { Bullet("Already in your vault, skipped: $it") }
                        if (p.emptyRows > 0) Bullet("Rows with nothing to save, skipped: ${p.emptyRows}")
                        if (p.unreadableLines.isNotEmpty()) Text("Could not be read, add these by hand: line ${p.unreadableLines.take(20).joinToString(", ")}${if (p.unreadableLines.size > 20) " and ${p.unreadableLines.size - 20} more" else ""}.", color = MaterialTheme.colorScheme.error)
                        if (p.notCarried.isNotEmpty()) Text("Won't be brought over: ${p.notCarried.joinToString(", ")}.")
                    }
                    if (fresh.isNotEmpty()) {
                        SectionCard("Check a few") {
                            Text("The names below should be user names, not passwords. If they look wrong, go back.")
                            fresh.take(5).forEach { e -> Bullet(e.title + (e.fields["username"] ?: e.fields["email"])?.let { " · $it" }.orEmpty()) }
                        }
                        Button(enabled = !working, modifier = Modifier.fillMaxWidth(), onClick = {
                            working = true; error = null
                            scope.launch {
                                val n = withContext(Dispatchers.Default) { runCatching { VaultImportStore.save(fresh) }.getOrDefault(-1) }
                                working = false
                                if (n >= 0) { added = n; fresh = emptyList() } else error = VaultStore.lastError ?: "Nothing was imported. Try again."
                            }
                        }) { Text(if (working) "Importing…" else "Import ${fresh.size}") }
                    } else Button(onClick = { added = 0 }, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
                }
                else -> {
                    SectionCard("Bring your logins to ShieldLark") {
                        Bullet("In your old password manager or browser, export your passwords as a CSV file on this phone.")
                        Bullet("Choose that file here. It is read on this phone only.")
                        Bullet("Then delete the file. It is not protected.")
                        Text("Works with Google Password Manager, Chrome, Firefox, Apple Passwords, Bitwarden, 1Password, LastPass, Dashlane, KeePassXC, Proton Pass, NordPass and Keeper. Passkeys and attachments are not part of CSV files.")
                    }
                    Button(enabled = !working, modifier = Modifier.fillMaxWidth(), onClick = {
                        runCatching { picker.launch(arrayOf("text/*", "application/csv", "application/vnd.ms-excel", "application/octet-stream")) }.onFailure { error = "This phone has no app for choosing files." }
                    }) { Text(if (working) "Reading…" else "Choose the CSV file") }
                    if (maybeKeeper) OutlinedButton(onClick = { text?.let { read(it, true) } }, modifier = Modifier.fillMaxWidth()) { Text("It is a Keeper export") }
                }
            }
            if (working) LinearProgressIndicator(Modifier.fillMaxWidth())
            error?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error) }
        }
    }
}
