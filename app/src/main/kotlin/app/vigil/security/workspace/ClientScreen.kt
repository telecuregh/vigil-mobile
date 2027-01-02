package app.vigil.security.workspace

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.*

private class Session(val archive: ClientArchive, val file: ClientFile, var blob: ByteArray, initial: ClientBook) {
    var book by mutableStateOf(initial)
    var message by mutableStateOf("")
    var working by mutableStateOf(false)
    suspend fun save(value: ClientBook) {
        val next = archive.seal(value)
        coroutineContextCheck()
        file.save(next,blob)
        blob = next
        withContext(Dispatchers.Main.immediate) { book = value }
    }
    suspend fun coroutineContextCheck() {
        currentCoroutineContext().ensureActive()
        check(VaultStore.unlocked.value)
    }
}

@Composable
internal fun ClientScreen(exit: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var active by remember { mutableStateOf<Session?>(null) }
    var alias by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf("Open") }
    var error by remember { mutableStateOf("") }
    var opening by remember { mutableStateOf(false) }
    val current = active
    if (current != null) {
        DisposableEffect(current) { onDispose { current.archive.close() } }
        key(current) { Desk(current) { active = null; alias = ""; mode = "Open" } }
        return
    }
    BackHandler { if (!opening) exit() }
    fun open(uri: Uri?) {
        val file = ClientFile(ctx.noBackupFilesDir,alias)
        val pass = password.toCharArray()
        opening = true
        password = ""
        confirm = ""
        error = ""
        scope.launch {
            var archive: ClientArchive? = null
            try {
                active = withContext(Dispatchers.IO) {
                    val raw = when (mode) {
                        "Create" -> null
                        "Restore" -> ClientFiles.input(ctx,requireNotNull(uri),ClientBook.MAX_ARCHIVE)
                        else -> file.read()
                    }
                    val key = ClientArchive.create(pass,raw)
                    archive = key
                    val book = if (raw == null) ClientBook(alias.trim()) else key.read(raw)
                    val blob = raw ?: key.seal(book)
                    ensureActive()
                    check(VaultStore.unlocked.value)
                    if (mode != "Open") file.save(blob,null)
                    Session(key,file,blob,book).apply {
                        if (mode == "Restore") message = "Restored ${book.docs.size} documents into a separate workspace."
                    }
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) {
                error = when (mode) {
                    "Create" -> "Use an unused workspace code and check free storage."
                    "Restore" -> "Check the backup and its password. Restore needs a new workspace code."
                    else -> "Check your workspace code and password."
                }
            } finally {
                pass.fill(' ')
                if (active == null) archive?.close()
                opening = false
            }
        }
    }
    val restore = rememberLauncherForActivityResult(OpenDocument()) { if (it != null && mode == "Restore" && password.isNotBlank()) open(it) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),verticalArrangement = Arrangement.spacedBy(12.dp)) {
        TextButton(exit,enabled = !opening) { Text("Back to Vault") }
        Text("Client workspaces",style = MaterialTheme.typography.headlineSmall)
        Text("Keep one client or engagement per workspace. Use a private code you can remember. Each workspace needs its own backup and password, separate from your vault.")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (option in listOf("Open","Create","Restore")) FilterChip(mode == option,{
                mode = option; password = ""; confirm = ""; error = ""
            },{ Text(option) },enabled = !opening)
        }
        OutlinedTextField(alias,{ alias = it.take(60) },Modifier.fillMaxWidth(),enabled = !opening,
            label = { Text(if (mode == "Open") "Workspace code" else "New workspace code") },singleLine = true)
        OutlinedTextField(password,{ password = it.take(256) },Modifier.fillMaxWidth(),enabled = !opening,
            label = { Text(if (mode == "Restore") "Backup password" else "Workspace password") },
            visualTransformation = PasswordVisualTransformation(),singleLine = true)
        if (mode == "Create") {
            OutlinedTextField(confirm,{ confirm = it.take(256) },Modifier.fillMaxWidth(),enabled = !opening,
                label = { Text("Repeat password") },visualTransformation = PasswordVisualTransformation(),singleLine = true)
            Text("Use at least 12 characters. A lost workspace password cannot be recovered.")
        }
        if (mode == "Restore") Text("Choose a .vclient backup to open a new copy. Existing workspaces stay unchanged.")
        if (error.isNotEmpty()) Text(error,color = MaterialTheme.colorScheme.error)
        Button({ if (mode == "Restore") restore.launch(arrayOf("*/*")) else open(null) },
            enabled = !opening && alias.isNotBlank() && password.isNotBlank() &&
                (mode != "Create" || password.length >= 12 && confirm == password)) { Text(mode) }
        if (opening) LinearProgressIndicator(Modifier.fillMaxWidth())
    }
}

@Composable
private fun Desk(session: Session, close: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val book = session.book
    val busy = session.working
    var tab by remember { mutableStateOf("Documents") }
    var viewing by remember { mutableStateOf<Pair<String,Int>?>(null) }
    var editing by remember { mutableStateOf<String?>(null) }
    var deleting by remember { mutableStateOf<String?>(null) }
    var selected by remember { mutableStateOf(setOf<String>()) }
    var query by remember { mutableStateOf("") }
    var hits by remember { mutableStateOf(emptyList<Citation>()) }
    var analysis by remember { mutableStateOf("") }
    var export by remember { mutableStateOf("") }
    var masks by remember { mutableStateOf<List<List<BoxMark>>>(emptyList()) }
    var pending by remember { mutableStateOf(false) }
    fun reset() { hits = emptyList(); analysis = "" }
    fun run(task: suspend () -> String) {
        if (session.working) return
        session.working = true
        session.message = ""
        scope.launch {
            try {
                session.message = withContext(Dispatchers.IO) {
                    session.coroutineContextCheck()
                    task()
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) {
                session.message = "Could not complete or verify this operation. Check storage, file access and workspace limits. Discard any incomplete export."
            } finally { session.working = false }
        }
    }
    val add = rememberLauncherForActivityResult(OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) {
            reset()
            run {
                val (next,skipped) = ClientFiles.batch(ctx,book,uris)
                if (next.docs.size != book.docs.size) session.save(next)
                "Imported ${next.docs.size-book.docs.size}. Skipped ${skipped.size}." +
                    if (skipped.isEmpty()) "" else " Duplicate, unreadable or over limit\n" + raw(skipped.joinToString("\n"))
            }
        }
    }
    val verify = rememberLauncherForActivityResult(OpenDocument()) { uri ->
        if (uri != null) run {
            val recovered = session.archive.read(ClientFiles.input(ctx,uri,ClientBook.MAX_ARCHIVE))
            if (ClientArchive.matches(book,recovered)) "Verified ${book.docs.size} files and ${book.pageCount} pages. All originals and records match."
            else "This backup differs from the open workspace. It contains ${recovered.docs.size} files and ${recovered.pageCount} pages. Nothing was replaced."
        }
    }
    fun save(uri: Uri?, type: String) {
        if (!pending) return
        pending = false
        if (uri == null) return
        val id = viewing?.first
        val chosen = masks
        run {
            val data = when (type) {
                "backup" -> session.blob
                "csv" -> book.csv().toByteArray()
                else -> ClientFiles.masked(ctx,book.docs.single { it.record.id == id },chosen)
            }
            session.coroutineContextCheck()
            ClientFiles.output(ctx,uri,data)
            "Saved and read back the ${type} file."
        }
    }
    val backup = rememberLauncherForActivityResult(CreateDocument("application/octet-stream")) { save(it,"backup") }
    val csv = rememberLauncherForActivityResult(CreateDocument("text/csv")) { save(it,"csv") }
    val pdf = rememberLauncherForActivityResult(CreateDocument("application/pdf")) { save(it,"pdf") }
    if (export.isNotEmpty()) AlertDialog(onDismissRequest = { export = "" },title = { Text("Save outside ShieldLark?") },
        text = { Text(if (export == "csv") "This unencrypted CSV contains all approved rows, including filenames. Check duplicates first. Choose a trusted location."
            else "This unencrypted PDF will show everything outside the black boxes. Check names, signatures and repeated details. The original stays in the workspace.") },
        confirmButton = { Button({
            pending = true
            if (export == "csv") csv.launch("expenses.csv") else pdf.launch("reviewed.pdf")
            export = ""
        }) { Text("Choose destination") } },
        dismissButton = { TextButton({ export = "" }) { Text("Cancel") } })
    if (deleting != null) AlertDialog(onDismissRequest = { deleting = null },title = { Text("Remove document and expense?") },
        text = { Text("This removes the workspace copy. Your original and existing backups stay unchanged.") },
        confirmButton = { TextButton({
            val id = deleting
            deleting = null
            selected = selected.filterNot { it == id }.toSet()
            reset()
            run { session.save(ClientBook(book.client,book.docs.filterNot { it.record.id == id })); "Removed." }
        }) { Text("Remove") } },dismissButton = { TextButton({ deleting = null }) { Text("Cancel") } })
    fun back() {
        if (busy) return
        when {
            viewing != null -> { viewing = null; masks = emptyList() }
            editing != null -> editing = null
            else -> close()
        }
    }
    BackHandler { back() }
    val view = viewing
    val edit = editing
    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp),verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(Modifier.fillMaxWidth(),horizontalArrangement = Arrangement.SpaceBetween) {
            Text(raw(book.client),Modifier.weight(1f),style = MaterialTheme.typography.titleLarge,maxLines = 2)
            TextButton({ back() },enabled = !busy) { Text(if (view == null && edit == null) "Close client" else "Back") }
        }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (session.message.isNotEmpty()) Card(onClick = { session.message = "" }) {
            Text(session.message,Modifier.heightIn(max = 115.dp).verticalScroll(rememberScrollState()).padding(10.dp))
        }
        if (view != null) {
            val doc = book.docs.single { it.record.id == view.first }
            PageReview(doc,view.second,busy) { boxes -> masks = boxes; export = "pdf" }
            return@Column
        }
        if (edit != null) {
            val doc = book.docs.single { it.record.id == edit }
            ExpenseEditor(doc,busy,{ viewing = edit to 0 }) { expense ->
                run {
                    session.save(book.update(edit) { it.copy(expense = expense) })
                    withContext(Dispatchers.Main) { editing = null }
                    "Expense saved."
                }
            }
            return@Column
        }
        Row(Modifier.horizontalScroll(rememberScrollState()),horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            for (label in listOf("Documents","Compare","Expenses","Backup")) FilterChip(tab == label,{
                tab = label; session.message = ""
            },{ Text(label) },enabled = !busy)
        }
        key(tab) {
            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()),verticalArrangement = Arrangement.spacedBy(10.dp)) {
                when (tab) {
                    "Documents" -> {
                        val pages = book.docs.flatMap { it.record.pages }
                        Text("${book.docs.size} files · ${pages.size} pages · ${pages.sumOf { it.marks.size }} suggested boxes")
                        Text("${pages.count { it.issue.isNotEmpty() }} incomplete pages. Review every page before sharing.")
                        Button({ add.launch(arrayOf("application/pdf","image/*")) },enabled = !busy) { Text("Import and scan files") }
                        Text("Up to 20 files, 12 MB total, 40 pages per workspace and 20 per PDF. Originals stay where you selected them.",style = MaterialTheme.typography.bodySmall)
                    }
                    "Compare" -> {
                        Text("Select two files to compare, or search all files in this workspace. Only matching passages go to the offline model.")
                        OutlinedTextField(query,{ query = it.take(300); reset() },Modifier.fillMaxWidth(),enabled = !busy,label = { Text("Question or clause, e.g. cancellation") })
                        Button({
                            val ids = selected.ifEmpty { book.docs.map { it.record.id }.toSet() }
                            reset()
                            run {
                                val results = book.search(query,ids)
                                val reply = if (selected.size == 2 && results.size == 2)
                                    runCatching { ClientFiles.compare(ctx,query,results) }.getOrNull() else null
                                withContext(Dispatchers.Main) { hits = results; analysis = reply.orEmpty() }
                                when {
                                    results.isEmpty() -> "No matching passage found. Check incomplete scans."
                                    results.size < ids.size -> "No matching passage in " + raw(book.docs.filter {
                                        it.record.id in ids && results.none { h -> h.id == it.record.id }
                                    }.joinToString { it.record.name })
                                    selected.size == 2 && reply.isNullOrBlank() -> "Showing text differences and sources. Local AI was unavailable or the input was held back."
                                    else -> ""
                                }
                            }
                        },enabled = !busy && query.isNotBlank() && book.docs.isNotEmpty()) { Text(if (selected.size == 2) "Compare passages" else "Search") }
                        if (selected.size == 2 && hits.size == 2) {
                            val changes = remember(hits) { wordingChanges(hits[0].text,hits[1].text) }
                            changes.lines().forEach { line -> Text(if (line.startsWith("[1] ")) raw(line) else line) }
                        }
                        if (analysis.isNotBlank()) Text(raw(tr("AI comparison · Verify against the originals")+"\n"+analysis))
                        hits.forEachIndexed { i,h ->
                            Card(onClick = { viewing = h.id to h.page },enabled = !busy) {
                                Column(Modifier.padding(12.dp)) {
                                    Text(raw("[${i+1}] ${h.name} · ${h.id.take(8)} · " + tr("Page ${h.page+1}")),style = MaterialTheme.typography.titleMedium)
                                    Text(raw(h.text))
                                }
                            }
                        }
                    }
                    "Expenses" -> {
                        val approved = book.docs.mapNotNull { it.record.expense }.filter { it.approved }
                        Text("${approved.size} approved rows. Review suggested amounts, currency and refund signs.")
                        approved.groupBy { it.currency }.forEach { (currency,rows) ->
                            Text("$currency ${rows.sumOf { it.total.toBigDecimal() }.toPlainString()}")
                        }
                        Button({ export = "csv" },enabled = !busy && approved.isNotEmpty()) { Text("Export approved CSV") }
                    }
                    else -> {
                        Text("Encrypted backup",style = MaterialTheme.typography.titleLarge)
                        Text("Includes ${book.docs.size} original files, ${book.pageCount} scanned pages and saved expense records. Skipped imports and unsaved edits are excluded.")
                        Button({ pending = true; backup.launch("workspace.vclient") },enabled = !busy) { Text("Save encrypted backup") }
                        OutlinedButton({ verify.launch(arrayOf("*/*")) },enabled = !busy) { Text("Verify against this workspace") }
                        Text("Verification opens the selected backup in memory. To rehearse a full restore, close this client, choose Restore and enter an unused code and the original workspace password.")
                    }
                }
                if (tab != "Backup") for (doc in book.docs) {
                    val r = doc.record
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp)) {
                            Text(raw(r.name),style = MaterialTheme.typography.titleMedium)
                            Text("${r.pages.size} pages · ${r.pages.sumOf { it.marks.size }} boxes · ${r.id.take(8)}")
                            r.pages.forEachIndexed { i,p -> if (p.issue.isNotEmpty()) Text("Page ${i+1} · ${p.issue}",color = MaterialTheme.colorScheme.error) }
                            when (tab) {
                                "Compare" -> FilterChip(r.id in selected,{
                                    selected = if (r.id in selected) selected-r.id else selected+r.id
                                    reset()
                                },{ Text(if (r.id in selected) "Selected" else "Select") },enabled = !busy && (selected.size < 2 || r.id in selected))
                                "Expenses" -> {
                                    val row = r.expense
                                    if (row != null) {
                                        Text(raw("${row.supplier} · ${row.currency} ${row.total} · " + tr(if (row.approved) "Approved" else "Draft")))
                                        if (book.docs.any { it !== doc && it.record.expense?.duplicateKey() == row.duplicateKey() })
                                            Text("Possible duplicate",color = MaterialTheme.colorScheme.error)
                                    }
                                    TextButton({ editing = r.id },enabled = !busy) { Text("Review expense") }
                                }
                                else -> Row {
                                    TextButton({ viewing = r.id to 0 },enabled = !busy) { Text("Review pages") }
                                    TextButton({ deleting = r.id },enabled = !busy) { Text("Remove") }
                                }
                            }
                        }
                    }
                }
                Spacer(Modifier.height(30.dp))
            }
        }
    }
}
