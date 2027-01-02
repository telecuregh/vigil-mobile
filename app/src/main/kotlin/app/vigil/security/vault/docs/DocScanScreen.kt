@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class, androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.vault.docs

import android.Manifest
import android.content.pm.PackageManager
import android.os.SystemClock
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.looking.LookGuard
import app.vigil.security.ui.PermissionBlocked
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.choiceRow
import app.vigil.security.ui.decorative
import app.vigil.security.ui.rememberPermissionAsk
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/** Opens the phone's file picker for the scan. Set by [docScanGate], which stays on the screen while the vault locks and unlocks. */
private var pickFile: ((picturesOnly: Boolean) -> Unit)? = null

/**
 * The scan that is going on, or null. Called by the vault screen in every state, so that a picked file still arrives when the
 * vault locked meanwhile, and so that the person hears why a scan is gone.
 */
@Composable
internal fun docScanGate(unlocked: Boolean): ScanSession? {
    val ctx = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val scan = DocScan.session
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) DocScan.picked(ctx, uri) }
    DisposableEffect(picker) {
        val mine: (Boolean) -> Unit = { only ->
            try { picker.launch(if (only) arrayOf("image/*") else arrayOf("image/*", "application/pdf")) }
            catch (_: Exception) { DocScan.session?.problem = "This phone has no file picker." }
        }
        pickFile = mine
        onDispose { if (pickFile === mine) pickFile = null }
    }
    // Android ends apps it needs the memory of. The pages were only in memory, so all that is left is to say so.
    var open by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) { if (open && DocScan.session == null && DocScan.note == null) DocScan.note = DocScan.Note("Scan not saved", "Android closed ShieldLark while you were scanning. The pages were only in memory, so they are gone. Please scan again.") }
    LaunchedEffect(scan) { open = scan != null }
    DisposableEffect(owner, unlocked) {
        val me = Any()
        fun look(visible: Boolean) = DocScan.visible(me, visible && unlocked)
        look(owner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED))
        val o = LifecycleEventObserver { _, e -> if (e == Lifecycle.Event.ON_START) look(true) else if (e == Lifecycle.Event.ON_STOP) look(false) }
        owner.lifecycle.addObserver(o)
        onDispose { owner.lifecycle.removeObserver(o); DocScan.visible(me, false) }
    }
    DocScan.note?.let { n ->
        AlertDialog(onDismissRequest = { DocScan.note = null }, title = { Text(n.title) }, text = { Text(n.text) },
            confirmButton = { TextButton({ DocScan.note = null }) { Text("OK") } })
    }
    return scan
}

/** Above the unlock form while a scan waits for it. */
@Composable
internal fun DocScanWaiting() {
    val s = DocScan.session ?: return
    if (!s.hasWork) return
    Column(Modifier.fillMaxWidth().padding(16.dp)) {
        SectionCard("Your scan is waiting") {
            Text("The vault locked. Your pages are still in memory and nothing was written to the phone. Unlock within 10 minutes to go on.")
            TextButton({ DocScan.end() }) { Text("Discard the scan") }
        }
    }
}

@Composable
internal fun DocScanHost(s: ScanSession) {
    var leaving by remember { mutableStateOf(false) }
    var lastTap by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
    val owner = LocalLifecycleOwner.current
    // Lining up a page takes time without a touch. That must not lock the vault, but a phone left lying must.
    LaunchedEffect(s) {
        while (true) {
            delay(10_000)
            if (owner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) && SystemClock.elapsedRealtime() - lastTap < DocScan.KEEP_OPEN_MS && VaultStore.unlocked.value) VaultStore.touch()
        }
    }
    fun leave() { if (s.busy != null) return; if (s.hasWork) leaving = true else { DocScan.openItem = s.target; DocScan.end() } }
    fun back() { when (s.step) {
        ScanStep.CAMERA -> if (s.pages.isNotEmpty()) s.step = ScanStep.PAGES else leave()
        ScanStep.CORNERS -> { if (s.busy == null) { s.dropPhoto(); s.step = if (s.pages.isEmpty()) ScanStep.CAMERA else ScanStep.PAGES } }
        ScanStep.PAGE -> if (s.busy == null) s.step = ScanStep.CORNERS
        ScanStep.PAGES -> leave()
        ScanStep.DETAILS -> if (s.pdf == null) s.step = ScanStep.PAGES else leave()
    } }
    BackHandler { back() }

    Column(Modifier.fillMaxSize().pointerInput(Unit) { awaitPointerEventScope { while (true) { awaitPointerEvent(PointerEventPass.Initial); lastTap = SystemClock.elapsedRealtime() } } }) {
        TopAppBar(title = { Text(when (s.step) { ScanStep.CAMERA -> "Scan a document"; ScanStep.CORNERS -> "Set the corners"; ScanStep.PAGE -> "Check the page"; ScanStep.PAGES -> "Pages"; ScanStep.DETAILS -> "What is it?" }, Modifier.asHeading()) },
            navigationIcon = { IconButton({ back() }) { Icon(Icons.Filled.ArrowBack, "Back") } },
            actions = { IconButton({ leave() }) { Icon(Icons.Filled.Close, "Discard the scan") } })
        s.busy?.let { Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) { LinearProgressIndicator(Modifier.fillMaxWidth()); Text(it, Modifier.announced().padding(vertical = 4.dp), style = MaterialTheme.typography.bodySmall) } }
        s.problem?.let { Text(it, Modifier.announced().padding(horizontal = 16.dp, vertical = 4.dp), color = MaterialTheme.colorScheme.error) }
        when (s.step) {
            ScanStep.CAMERA -> CameraStep(s)
            // The watch for a second face uses a camera too, and many phones run only one at a time.
            else -> LookGuard(onLock = { VaultStore.lock() }) { when (s.step) {
                ScanStep.CORNERS -> CornersStep(s)
                ScanStep.PAGE -> PageStep(s)
                ScanStep.PAGES -> PagesStep(s)
                else -> DetailsStep(s)
            } }
        }
    }
    if (leaving) AlertDialog(onDismissRequest = { leaving = false }, title = { Text("Discard this scan?") }, text = { Text("Nothing was saved yet. The pages will be gone.") },
        confirmButton = { TextButton({ leaving = false; DocScan.openItem = s.target; DocScan.end() }) { Text("Discard", color = MaterialTheme.colorScheme.error) } },
        dismissButton = { TextButton({ leaving = false }) { Text("Keep scanning") } })
}

@Composable
private fun FromPhone(s: ScanSession, modifier: Modifier = Modifier) =
    OutlinedButton({ pickFile?.invoke(s.pages.isNotEmpty()) }, modifier, enabled = s.busy == null) { Icon(Icons.Outlined.FolderOpen, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Use a photo or file already on this phone") }

// ── Camera ────────────────────────────────────────────────────────────

@Composable
private fun ColumnScope.CameraStep(s: ScanSession) {
    val ctx = LocalContext.current
    var granted by remember { mutableStateOf(ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) }
    val ask = rememberPermissionAsk { granted = ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED }
    if (!granted) {
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            SectionCard("ShieldLark needs the camera for this") {
                Text("It takes a picture of your document and puts it straight into the encrypted vault. The picture never goes to your gallery or to another app. If vault sync is on, your own phones get an encrypted copy.")
                Button({ ask.ask(Manifest.permission.CAMERA) }, Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("Allow the camera") }
                if (ask.blocked) PermissionBlocked("Camera")
            }
            SectionCard("Without the camera") { Text("You can also use a photo or a PDF that is already on this phone."); FromPhone(s, Modifier.fillMaxWidth()) }
        }
        return
    }

    val owner = LocalLifecycleOwner.current
    val degrees = (ctx.display()?.rotation ?: 0) * 90
    var choice by remember { mutableStateOf<DocCamera.Choice?>(null) }
    var missing by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { choice = withContext(Dispatchers.IO) { DocCamera.choose(ctx) }; missing = choice == null }
    var resumed by remember { mutableStateOf(owner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) }
    DisposableEffect(owner) {
        val o = LifecycleEventObserver { _, e -> if (e == Lifecycle.Event.ON_RESUME) resumed = true else if (e == Lifecycle.Event.ON_PAUSE) resumed = false }
        owner.lifecycle.addObserver(o); onDispose { owner.lifecycle.removeObserver(o) }
    }
    var surface by remember { mutableStateOf<SurfaceHolder?>(null) }
    var camera by remember { mutableStateOf<DocCamera?>(null) }
    var ready by remember { mutableStateOf(false) }
    var light by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf<String?>(null) }
    var retry by remember { mutableIntStateOf(0) }

    // Runs only while this screen is in front: a call or another app gets the camera at once, and it comes back afterwards.
    DisposableEffect(choice, surface, resumed, retry) {
        val c = choice; val h = surface
        val cam = if (c != null && h != null && resumed) DocCamera(ctx, c, h.surface, degrees, onReady = { ready = true; failed = null },
            onPhoto = { DocScan.photo(s, it) }, onError = { failed = it }).also { it.start(); if (light) it.light(true) } else null
        camera = cam
        onDispose { ready = false; camera = null; cam?.close() }
    }
    LaunchedEffect(light, ready) { if (ready) camera?.light(light) }

    Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
        val c = choice
        if (missing) Text("ShieldLark could not find a camera on the back of this phone.", Modifier.padding(24.dp).announced())
        else if (c != null) {
            // The whole picture is on the screen, so nothing lands in the photo unseen.
            Box(Modifier.aspectRatio(c.aspect(degrees), matchHeightConstraintsFirst = c.aspect(degrees) < 1f)) {
                AndroidView({ context -> SurfaceView(context).apply {
                    setSecure(true); holder.setFixedSize(c.preview.width, c.preview.height)
                    holder.addCallback(object : SurfaceHolder.Callback {
                        override fun surfaceCreated(h: SurfaceHolder) = Unit
                        override fun surfaceChanged(h: SurfaceHolder, format: Int, width: Int, height: Int) { if (width == c.preview.width && height == c.preview.height) surface = h }
                        override fun surfaceDestroyed(h: SurfaceHolder) { surface = null }
                    })
                } }, Modifier.fillMaxSize())
                Canvas(Modifier.fillMaxSize().decorative()) {
                    val m = size.minDimension * 0.06f; val arm = size.minDimension * 0.12f; val w = 4.dp.toPx()
                    for (x in listOf(m, size.width - m)) for (y in listOf(m, size.height - m)) {
                        val dx = if (x == m) arm else -arm; val dy = if (y == m) arm else -arm
                        drawLine(Color.White, Offset(x, y), Offset(x + dx, y), w); drawLine(Color.White, Offset(x, y), Offset(x, y + dy), w)
                    }
                }
            }
        }
    }
    Column(Modifier.heightIn(max = 320.dp).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        failed?.let { Text(it, Modifier.announced(), color = MaterialTheme.colorScheme.error); TextButton({ failed = null; retry++ }) { Text("Try the camera again") } }
        if (!missing) Text("Lay the document flat on a darker surface. Keep all four corners in the picture and avoid glare.", style = MaterialTheme.typography.bodySmall)
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly, verticalAlignment = Alignment.CenterVertically) {
            if (choice?.light == true) FilledTonalIconToggleButton(light, { light = it }, Modifier.size(56.dp)) { Icon(if (light) Icons.Filled.FlashlightOn else Icons.Filled.FlashlightOff, if (light) "Turn the light off" else "Turn the light on") }
            if (!missing) Button({ camera?.take() }, Modifier.heightIn(min = 56.dp), enabled = ready && s.busy == null) { Icon(Icons.Filled.PhotoCamera, null); Spacer(Modifier.width(8.dp)); Text("Take picture") }
        }
        FromPhone(s, Modifier.fillMaxWidth())
        Text("Pictures taken here go into the vault only, never to your gallery.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

private fun android.content.Context.display() = getSystemService(android.hardware.display.DisplayManager::class.java).getDisplay(android.view.Display.DEFAULT_DISPLAY)

// ── Corners and page ──────────────────────────────────────────────────

@Composable
private fun CornersStep(s: ScanSession) = Column(Modifier.fillMaxSize()) {
    val view = s.view; val mark = MaterialTheme.colorScheme.primary
    Box(Modifier.weight(1f).fillMaxWidth().padding(16.dp), contentAlignment = Alignment.Center) {
        if (view != null && !view.isRecycled) {
            val ratio = view.width.toFloat() / view.height
            Box(Modifier.aspectRatio(ratio, matchHeightConstraintsFirst = ratio < 1f).pointerInput(view) {
                var corner = -1; var at = Pt(0f, 0f)
                detectDragGestures(onDragStart = { p ->
                    // The nearest corner follows the finger's movement, so the finger does not have to cover it.
                    val x = p.x / size.width; val y = p.y / size.height
                    corner = s.corners.points.indices.minBy { i -> val c = s.corners.points[i]; (c.x - x) * (c.x - x) + (c.y - y) * (c.y - y) }
                    at = s.corners.points[corner]
                }) { change, by ->
                    change.consume()
                    at = Pt((at.x + by.x / size.width).coerceIn(0f, 1f), (at.y + by.y / size.height).coerceIn(0f, 1f))
                    s.corners.with(corner, at)?.let { s.corners = it }
                }
            }) {
                Image(remember(view) { view.asImageBitmap() }, tr("Your photo, with the four corners of the page marked"), Modifier.fillMaxSize())
                Canvas(Modifier.fillMaxSize().decorative()) {
                    val p = s.corners.points.map { Offset(it.x * size.width, it.y * size.height) }
                    val path = Path().apply { moveTo(p[0].x, p[0].y); p.drop(1).forEach { lineTo(it.x, it.y) }; close() }
                    drawPath(path, mark.copy(alpha = 0.2f)); drawPath(path, mark, style = Stroke(3.dp.toPx()))
                    p.forEach { drawCircle(Color.White, 12.dp.toPx(), it); drawCircle(mark, 12.dp.toPx(), it, style = Stroke(4.dp.toPx())) }
                }
            }
        }
    }
    Column(Modifier.heightIn(max = 300.dp).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(if (s.guessed) "ShieldLark guessed the edges. Drag near a corner to move it." else "ShieldLark did not find clear edges. Drag near a corner to move it, or use the whole picture.", Modifier.announced(), style = MaterialTheme.typography.bodyMedium)
        Button({ DocScan.straighten(s) }, Modifier.fillMaxWidth().heightIn(min = 52.dp), enabled = s.busy == null) { Text("Straighten") }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton({ s.corners = Corners.WHOLE; DocScan.straighten(s, Corners.WHOLE) }, enabled = s.busy == null) { Text("Use the whole picture") }
            TextButton({ s.dropPhoto(); s.step = ScanStep.CAMERA }, enabled = s.busy == null) { Text("Take it again") }
        }
    }
}

@Composable
private fun PageStep(s: ScanSession) = Column(Modifier.fillMaxSize()) {
    val page = s.page
    Box(Modifier.weight(1f).fillMaxWidth().padding(16.dp), contentAlignment = Alignment.Center) {
        if (page != null && !page.isRecycled) Image(remember(page) { page.asImageBitmap() }, tr("The straightened page"), Modifier.fillMaxSize())
    }
    Column(Modifier.heightIn(max = 300.dp).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            AssistChip({ DocScan.straighten(s, s.corners.turned()) }, { Text("Turn") }, enabled = s.busy == null, leadingIcon = { Icon(Icons.Filled.RotateRight, null, Modifier.size(18.dp)) })
            FilterChip(s.clear, { DocScan.straighten(s, clear = !s.clear) }, { Text("Clearer") }, enabled = s.busy == null, leadingIcon = { Icon(Icons.Outlined.Contrast, null, Modifier.size(18.dp)) })
        }
        Text("Check that you can read everything. Clearer makes paper white and print dark. Keep the colors for an ID.", style = MaterialTheme.typography.bodySmall)
        Button({ DocScan.keepPage(s) }, Modifier.fillMaxWidth().heightIn(min = 52.dp), enabled = s.busy == null) { Text("Use this page") }
        TextButton({ s.step = ScanStep.CORNERS }, enabled = s.busy == null) { Text("Set the corners again") }
    }
}

@Composable
private fun PagesStep(s: ScanSession) = Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
    Text(if (s.pages.size == 1) "1 page" else "${s.pages.size} pages", style = MaterialTheme.typography.titleMedium)
    s.pages.forEachIndexed { i, p ->
        key(p) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                if (!p.thumb.isRecycled) Image(remember(p) { p.thumb.asImageBitmap() }, null, Modifier.size(96.dp))
                Text("Page ${i + 1}", Modifier.weight(1f).padding(horizontal = 12.dp))
                IconButton({ s.pages.remove(p); p.wipe(); if (s.pages.isEmpty()) s.step = ScanStep.CAMERA }, enabled = s.busy == null) { Icon(Icons.Outlined.Delete, "Remove page ${i + 1}") }
            }
        }
    }
    Button({ DocScan.details(s) }, Modifier.fillMaxWidth().heightIn(min = 52.dp), enabled = s.busy == null) { Text("Continue") }
    if (s.pages.size < PagePdf.MAX_PAGES) {
        OutlinedButton({ s.step = ScanStep.CAMERA }, Modifier.fillMaxWidth().heightIn(min = 48.dp), enabled = s.busy == null) { Icon(Icons.Filled.Add, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Add a page, such as the back") }
    } else Text("One document can have up to ${PagePdf.MAX_PAGES} pages.", style = MaterialTheme.typography.bodySmall)
    Text("Several pages are saved as one PDF.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

// ── Form ──────────────────────────────────────────────────────────────

@Composable
private fun DetailsStep(s: ScanSession) {
    val items by VaultStore.items.collectAsState()
    var choosing by remember { mutableStateOf(false) }
    val into = items.firstOrNull { it.id == s.into }
    val read = s.reading
    // Already an item: its kind decides which parts are asked for.
    val kind = if (into != null) DocItems.kind(into) else s.kind
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        SectionCard("Save as") {
            Row(Modifier.choiceRow(s.into == null) { s.into = null }.heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) { RadioButton(s.into == null, null); Spacer(Modifier.width(12.dp)); Text("A new item") }
            Row(Modifier.choiceRow(s.into != null) { choosing = true }.heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                RadioButton(s.into != null, null); Spacer(Modifier.width(12.dp)); if (into == null) Text("Add to an item I already have") else Text(raw(into.title))
            }
        }
        if (into == null) SectionCard("Document") {
            read?.kind?.let { Text("ShieldLark thinks this is: ${it.label}. Please choose.", Modifier.announced(), style = MaterialTheme.typography.bodySmall) }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) { DocKind.entries.filter { it != DocKind.CARD }.forEach { k -> FilterChip(s.kind == k, { s.kind = k }, { Text(k.label) }) } }
            OutlinedTextField(s.title, { s.title = it }, Modifier.fillMaxWidth(), label = { Text("Title") }, placeholder = { Text((s.kind ?: DocKind.OTHER).label) }, singleLine = true)
        }
        if (kind != null) SectionCard("Details") {
            val form = DocItems.form(kind); val found = read?.suggestions.orEmpty().filter { x -> form.any { it.first == x.field } }
            when {
                found.isNotEmpty() -> Text("Read by the phone. Compare each one with the document before you tap Use: the camera can misread a letter or number.", style = MaterialTheme.typography.bodySmall)
                s.unread -> Text("The phone could not read the print on this document. You can type the details.", style = MaterialTheme.typography.bodySmall)
                else -> Text("The phone found no details it is sure about. You can type them, or save without them.", style = MaterialTheme.typography.bodySmall)
            }
            if (read?.expired == true) Text("The expiry date ShieldLark read is in the past.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            form.forEach { (field, label) ->
                val now = s.fields[field] ?: into?.fields?.get(field).orEmpty()
                if (field == DocItems.EXPIRY && into?.type != ItemType.CARD) ExpiryField(now, label) { s.fields[field] = it }
                else OutlinedTextField(now, { s.fields[field] = it }, Modifier.fillMaxWidth(), label = { Text(label) }, singleLine = true)
                val offers = found.filter { it.field == field && it.value != now }
                if (offers.any { it.asks }) Text("This date can be read two ways. Which one is right?", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                offers.forEach { o ->
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(if (field == DocItems.EXPIRY || field == "dob") o.shown else raw(o.shown), fontWeight = FontWeight.Medium)
                            Text(when (o.source) { DocReader.Source.CHECKED -> "Read by the phone, its check digit matches"; DocReader.Source.CODE -> "Read by the phone from the document's code"; DocReader.Source.PRINT -> "Read by the phone, please check" }, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        TextButton({ s.fields[field] = if (field == "dob") o.shown else o.value }) { Text("Use") }
                    }
                }
            }
        }
        Button({ DocScan.save(s) }, Modifier.fillMaxWidth().heightIn(min = 52.dp), enabled = s.busy == null && (into != null || (s.into == null && s.kind != null))) { Icon(Icons.Filled.Lock, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Save in the vault") }
        if (into == null && s.kind == null) Text("Choose what it is first.", style = MaterialTheme.typography.bodySmall)
        Text("The document is encrypted in the vault. A vault backup holds it only if you choose the backup with files.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    if (choosing) {
        val fit = items.filter { !it.decoy && it.type in setOf(ItemType.IDENTITY, ItemType.NOTE, ItemType.OTHER, ItemType.CARD) }.sortedBy { it.title.lowercase() }
        AlertDialog(onDismissRequest = { choosing = false }, title = { Text("Add to which item?") }, text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                if (fit.isEmpty()) Text("Your vault has no ID, card or note yet.")
                fit.forEach { i -> ListItem({ Text(raw(i.title)) }, Modifier.clickable(role = Role.Button) { s.into = i.id; choosing = false }, supportingContent = { Text(i.type.label) }) }
            }
        }, confirmButton = {}, dismissButton = { TextButton({ choosing = false }) { Text("Cancel") } })
    }
}
