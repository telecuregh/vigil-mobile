@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package app.vigil.security.safeshare

import android.content.ClipData
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.provider.DocumentsContract
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculateCentroid
import androidx.compose.foundation.gestures.calculatePan
import androidx.compose.foundation.gestures.calculateZoom
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChanged
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.SideBySide
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.expands
import app.vigil.security.ui.picture
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.roundToInt

private const val MISS = "ShieldLark can miss things. Check every page before you send it."

/** "Safe to share": finds private details in a photo or PDF, lets the person check them, and makes a new copy without them. All on this phone. */
@Composable
fun SafeShareScreen(onBack: () -> Unit, received: List<Uri>? = null) {
    val m: SafeShareModel = viewModel()
    val ctx = LocalContext.current
    LaunchedEffect(Unit) { withContext(Dispatchers.IO) { runCatching { SafeFiles.sweep(ctx) } } }
    LaunchedEffect(received) { if (received != null && !m.received) { m.received = true; m.open(received) } }

    var leaving by remember { mutableStateOf(false) }
    val busy = m.step == Step.WORKING || m.step == Step.REVIEW
    fun back() { if (busy) leaving = true else onBack() }
    BackHandler(busy) { leaving = true }
    if (leaving) AlertDialog(onDismissRequest = { leaving = false }, title = { Text("Stop and leave?") }, text = { Text("The boxes on these pages are not kept. Your original is not changed.") },
        confirmButton = { TextButton({ leaving = false; m.restart(); onBack() }) { Text("Leave") } }, dismissButton = { TextButton({ leaving = false }) { Text("Stay") } })

    Scaffold(topBar = { TopAppBar(colors = app.vigil.security.ui.securityBarColors(), title = { Text("Safe to share", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold) },
        navigationIcon = { IconButton(onClick = ::back) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") } }) }) { pad ->
        // A new step starts at the top of the screen.
        val scroll = remember(m.step) { androidx.compose.foundation.ScrollState(0) }
        Column(Modifier.fillMaxSize().padding(pad).verticalScroll(scroll).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            m.error?.let { Text(it, Modifier.announced(true), color = MaterialTheme.colorScheme.error) }
            when (m.step) {
                Step.START -> Start(m)
                Step.WORKING -> Working(m)
                Step.READY -> Ready(m)
                Step.REVIEW -> Review(m)
                Step.DONE -> Done(m)
            }
        }
    }
}

@Composable
private fun Start(m: SafeShareModel) {
    val photos = rememberLauncherForActivityResult(ActivityResultContracts.PickMultipleVisualMedia(SafeShareModel.MAX_PHOTOS)) { if (it.isNotEmpty()) m.open(it) }
    val pdf = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { if (it != null) m.open(listOf(it)) }
    Text("Before you send a photo or PDF, ShieldLark finds card numbers, IDs, addresses and hidden details in it. You check them, and ShieldLark makes a new copy where they are gone for good. Your original is not changed.")
    Text("Everything happens on this phone. The photo or PDF is not sent to ShieldLark.")
    SideBySide(pieces = arrayOf(
        { mod -> Button({ runCatching { photos.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }.onFailure { m.error = "No picture picker is available on this phone." } }, mod) { Text("Choose photos") } },
        { mod -> OutlinedButton({ runCatching { pdf.launch(arrayOf(SafeShareModel.PDF)) }.onFailure { m.error = "No file picker is available on this phone." } }, mod) { Text("Choose a PDF") } },
    ))
    Text("You can also tap Share in another app and pick \"Safe to share\".", style = MaterialTheme.typography.bodyMedium)
    SectionCard(title = "What ShieldLark can't find") {
        Bullet("Faces, signatures and handwriting. Cover those by hand.")
        Bullet("Most names. ShieldLark finds one only next to a word like \"Name:\", above an address, or on some cards and licenses.")
        Bullet("Words in letters other than Latin, and words that are blurry or very small.")
    }
}

@Composable
private fun Working(m: SafeShareModel) {
    // A long PDF takes minutes, and a dark screen would slow it down or stop it.
    val view = LocalView.current
    DisposableEffect(view) { view.keepScreenOn = true; onDispose { view.keepScreenOn = false } }
    Text(m.doing, Modifier.announced(), style = MaterialTheme.typography.titleMedium)
    val p = m.part
    if (p == null) LinearProgressIndicator(Modifier.fillMaxWidth()) else { LinearProgressIndicator({ p }, Modifier.fillMaxWidth()); Text("${(p * 100).roundToInt()}% done") }
    OutlinedButton({ m.stop() }, Modifier.fillMaxWidth()) { Text("Stop") }
}

@Composable
private fun Ready(m: SafeShareModel) {
    if (m.isPdf) {
        val o = m.originals[0]
        SectionCard(title = "Your PDF") {
            Text("Pages: ${o.pages}")
            Text("The new PDF is made of pictures of the pages. Text in it can't be selected or searched, links can't be tapped, and form fields can't be filled in. That is what makes sure nothing stays hidden in it.")
            Text("Compare the new PDF with the original before you send it: notes or answers typed into a form may be missing.")
            if (o.details.isNotEmpty()) { Text("Hidden in the original:", fontWeight = FontWeight.SemiBold); o.details.forEach { Bullet(it) } }
        }
        Button({ m.search() }, Modifier.fillMaxWidth()) { Text("Find private details") }
        OutlinedButton({ m.make(false) }, Modifier.fillMaxWidth()) { Text("Only remove hidden details") }
    } else {
        m.originals.forEachIndexed { i, o ->
            SectionCard(title = if (m.originals.size > 1) "Hidden details in photo ${i + 1}" else "Hidden details in this photo") {
                if (o.details.isEmpty()) Text("ShieldLark found none it knows. Anything else hidden in the file is still left out of the new copy.") else o.details.forEach { Bullet(it) }
            }
        }
        Text("Hidden details are removed either way. You can also look for private things you can see in the picture.")
        Button({ m.search() }, Modifier.fillMaxWidth()) { Text("Find private details") }
        OutlinedButton({ m.make(false) }, Modifier.fillMaxWidth()) { Text("Only remove hidden details") }
        Text("Very large photos are saved a little smaller. A moving picture keeps only its first frame.", style = MaterialTheme.typography.bodySmall)
    }
    TextButton({ m.restart() }) { Text("Choose something else") }
}

@Composable
private fun Review(m: SafeShareModel) {
    val at = m.page.coerceIn(0, m.pages.lastIndex); val page = m.pages[at]; val marks = m.marks[at].orEmpty()
    m.notice?.let { Text(it, Modifier.announced(true), color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.SemiBold) }
    Text(MISS, fontWeight = FontWeight.SemiBold)
    val total = m.marks.values.sumOf { p -> p.count { it.on } }
    Text(if (total == 0) "Nothing is covered yet." else "Covered in all: $total", Modifier.announced())
    PagePicker(at, m.pages.size, { m.page = it }, { i -> m.marks[i].orEmpty().count { it.on } })

    var draw by rememberSaveable { mutableStateOf(false) }
    Picture(at, { m.picture(it) }) { shown ->
        LaunchedEffect(Unit) { m.looked[at] = true }
        PageBoard(shown, "Page ${at + 1}. Covered here: ${marks.count { it.on }}. Use the switches below to change what is covered.", marks, draw, { m.toggle(it) }, { m.cover(it) })
    }
    page.problem?.let { Text(it, Modifier.announced(), color = MaterialTheme.colorScheme.error) }
    SideBySide(pieces = arrayOf(
        { mod -> FilterChip(!draw, { draw = false }, { Text("Tap and move") }, mod.heightIn(min = 48.dp)) },
        { mod -> FilterChip(draw, { draw = true }, { Text("Draw a box") }, mod.heightIn(min = 48.dp)) },
    ))
    Text(if (draw) "Drag a finger over what you want to cover." else "Tap a box to cover or uncover it. Pinch to zoom. Black is covered. A dashed frame is not.", style = MaterialTheme.typography.bodySmall)

    val found = marks.filter { !it.byPerson }; val mine = marks.filter { it.byPerson }
    if (found.isNotEmpty()) SectionCard(title = "Found on this page") {
        val (sure, unsure) = found.partition { it.sure }
        sure.forEach { MarkRow(it, m) }
        if (unsure.isNotEmpty()) { Text("ShieldLark is not sure about these", Modifier.asHeading(), fontWeight = FontWeight.SemiBold); unsure.forEach { MarkRow(it, m) } }
    } else if (page.problem == null) Text("ShieldLark found nothing private on this page. That does not mean there is nothing.")
    if (mine.isNotEmpty()) SectionCard(title = "Covered by you") { mine.forEach { MarkRow(it, m) } }
    OutlinedButton({ m.cover(Area(0f, 0f, 1f, 1f)) }, Modifier.fillMaxWidth()) { Text("Cover this whole page") }

    if (page.lines.isNotEmpty()) {
        var open by rememberSaveable(at) { mutableStateOf(false) }
        TextButton({ open = !open }, Modifier.expands(open)) { Text("Cover a line from a list") }
        if (open) page.lines.forEachIndexed { i, (text, areas) ->
            val on = mine.any { it.kind == PrivateKind.LINE && it.areas == areas }
            Row(Modifier.fillMaxWidth().toggleRow(on, role = androidx.compose.ui.semantics.Role.Checkbox) { m.coverLine(i, it) }, verticalAlignment = Alignment.CenterVertically) {
                Checkbox(on, null); Spacer(Modifier.width(10.dp)); Text(raw(text), Modifier.weight(1f)) }
        }
    }
    if (m.pages.size > 1) {
        val kinds = m.marks.values.flatten().filter { !it.byPerson }.groupBy { it.kind }
        if (kinds.isNotEmpty()) SectionCard(title = if (m.isPdf) "Everything found in this PDF" else "Everything found in these photos") {
            kinds.toSortedMap().forEach { (k, all) -> val on = all.all { it.on }
                Row(Modifier.fillMaxWidth().toggleRow(on) { m.setKind(k, it) }, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) { Text(k.title); Text("${all.count { it.on }} of ${all.size} covered", style = MaterialTheme.typography.bodySmall) }; Switch(on, null) } }
        }
    }

    val unseen = m.pages.indices.count { m.looked[it] != true }
    var ask by remember { mutableStateOf(false) }
    Button({ if (unseen > 0 || total == 0) ask = true else m.make(true) }, Modifier.fillMaxWidth()) { Text("Make the safe copy") }
    Text("Covered parts are painted black in the new copy. There is nothing under the black, so nobody can bring it back.", style = MaterialTheme.typography.bodySmall)
    if (ask) AlertDialog(onDismissRequest = { ask = false }, title = { Text(if (unseen > 0) "You have not looked at every page" else "Nothing is covered") },
        text = { Text(if (unseen > 0) "Pages you have not looked at: $unseen. $MISS" else "The new copy will show everything you can see now. Only the hidden details are removed.") },
        confirmButton = { TextButton({ ask = false; m.make(true) }) { Text("Make the copy anyway") } }, dismissButton = { TextButton({ ask = false }) { Text("Go back") } })
}

@Composable
private fun MarkRow(k: Mark, m: SafeShareModel) = Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
    Row(Modifier.weight(1f).toggleRow(k.on) { m.toggle(k.id) }, verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) { Text(k.kind.title); if (k.text.isNotBlank()) Text(raw(k.text.take(120)), style = MaterialTheme.typography.bodySmall) }
        Spacer(Modifier.width(8.dp)); Switch(k.on, null)
    }
    if (k.byPerson) TextButton({ m.remove(k.id) }) { Text("Remove") }
}

@Composable
private fun PagePicker(at: Int, count: Int, go: (Int) -> Unit, covered: ((Int) -> Int)?) {
    if (count < 2) return
    var list by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        TextButton({ go(at - 1) }, enabled = at > 0) { Text("Previous") }
        Box { TextButton({ list = true }) { Text("Page ${at + 1} of $count") }
            DropdownMenu(list, { list = false }) { for (i in 0 until count) { val n = covered?.invoke(i) ?: 0
                DropdownMenuItem({ Text(if (n > 0) "Page ${i + 1}: $n covered" else "Page ${i + 1}") }, { list = false; go(i) }) } } }
        TextButton({ go(at + 1) }, enabled = at < count - 1) { Text("Next") }
    }
}

/** Loads a page off the main thread. A page that was not shown must not count as looked at, so [content] runs only with a picture. */
@Composable
private fun Picture(at: Int, load: suspend (Int) -> Bitmap?, content: @Composable (Bitmap) -> Unit) = key(at) {
    val got by produceState<Pair<Boolean, Bitmap?>>(false to null) { value = true to load(at) }
    val b = got.second
    when {
        b != null -> content(b)
        got.first -> Text("ShieldLark can't show this page.", Modifier.announced(), color = MaterialTheme.colorScheme.error)
        else -> Box(Modifier.fillMaxWidth().height(240.dp), Alignment.Center) { CircularProgressIndicator() }
    }
}

/** The page with its boxes: tap to switch a box, drag to draw one, two fingers to zoom and move. */
@Composable
private fun PageBoard(b: Bitmap, say: String, marks: List<Mark>, draw: Boolean, onTap: (Int) -> Unit, onDrawn: (Area) -> Unit) {
    val known = Color(0xFF00C853).readable(); val unsure = Color(0xFFFFAB00).readable(); val open = Color(0xFFD50000).readable()
    val image = remember(b) { b.asImageBitmap() }
    var view by remember(b) { mutableStateOf(PageView(0f, 0f, b.width.toFloat(), b.height.toFloat())) }
    var draft by remember(b) { mutableStateOf<Area?>(null) }
    val nowMarks by rememberUpdatedState(marks); val nowDraw by rememberUpdatedState(draw)
    val tap by rememberUpdatedState(onTap); val done by rememberUpdatedState(onDrawn)
    val most = (LocalConfiguration.current.screenHeightDp * 0.62f).dp
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val h = minOf(maxWidth * (b.height.toFloat() / b.width.coerceAtLeast(1)), most).coerceAtLeast(160.dp)
        Canvas(Modifier.fillMaxWidth().height(h).clipToBounds().border(1.dp, MaterialTheme.colorScheme.outlineVariant).background(MaterialTheme.colorScheme.surfaceVariant).picture(say)
            .onSizeChanged { view = view.copy(viewW = it.width.toFloat(), viewH = it.height.toFloat()).held() }
            .pointerInput(b) {
                awaitEachGesture {
                    val first = awaitFirstDown(requireUnconsumed = false); val from = first.position; var moved = false; var two = false
                    if (nowDraw) first.consume()
                    while (true) {
                        val e = awaitPointerEvent(); val down = e.changes.filter { it.pressed }
                        if (down.isEmpty()) break
                        if (down.size >= 2) {
                            two = true; draft = null
                            val c = e.calculateCentroid(); val p = e.calculatePan()
                            if (c != Offset.Unspecified) view = view.zoomed(e.calculateZoom(), c.x, c.y).moved(p.x, p.y)
                            e.changes.forEach { it.consume() }
                        } else if (!two) {
                            val c = down[0]
                            if (!moved && (c.position - from).getDistance() > viewConfiguration.touchSlop) moved = true
                            if (moved && nowDraw) { val (x0, y0) = view.toPage(from.x, from.y); val (x1, y1) = view.toPage(c.position.x, c.position.y); draft = SafeAreas.drawn(x0, y0, x1, y1); c.consume() }
                            // Not zoomed in, a drag belongs to the screen, which scrolls.
                            else if (moved && view.zoom > 1.01f && c.positionChanged()) { val d = c.position - c.previousPosition; view = view.moved(d.x, d.y); c.consume() }
                            else if (c.isConsumed) moved = true
                        }
                    }
                    val made = draft; draft = null
                    if (made != null && !two) done(made)
                    else if (!moved && !two && !nowDraw) { val (x, y) = view.toPage(from.x, from.y)
                        // The smallest box under the finger, so one inside another can be reached.
                        nowMarks.filter { k -> k.areas.any { it.has(x, y) } }.minByOrNull { k -> k.areas.filter { it.has(x, y) }.minOf { it.size } }?.let { tap(it.id) } }
                }
            }) {
            val v = view
            drawImage(image, dstOffset = IntOffset(v.left.roundToInt(), v.top.roundToInt()), dstSize = IntSize(v.shownW.roundToInt().coerceAtLeast(1), v.shownH.roundToInt().coerceAtLeast(1)))
            val line = 2.dp.toPx()
            fun box(a: Area, on: Boolean, sure: Boolean) { val r = v.toView(a); val o = Offset(r.left, r.top); val s = Size(r.width, r.height)
                // A little see-through here, so the person can check what is under it. The copy gets solid black.
                if (on) { drawRect(Color.Black.copy(alpha = .72f), o, s); drawRect(if (sure) known else unsure, o, s, style = Stroke(line)) }
                else drawRect(open, o, s, style = Stroke(line, pathEffect = PathEffect.dashPathEffect(floatArrayOf(line * 4, line * 3)))) }
            marks.forEach { k -> k.areas.forEach { box(it, k.on, k.sure) } }
            draft?.let { box(it, true, true) }
        }
    }
}

@Composable
private fun Done(m: SafeShareModel) {
    val ctx = LocalContext.current; val scope = rememberCoroutineScope()
    var told by remember { mutableStateOf<String?>(null) }; var bad by remember { mutableStateOf(false) }
    var saving by rememberSaveable { mutableIntStateOf(-1) }
    val save = rememberLauncherForActivityResult(SaveAs) { uri ->
        val c = m.copies.getOrNull(saving); saving = -1
        if (uri != null) scope.launch {
            val ok = c != null && withContext(Dispatchers.IO) { runCatching { ctx.contentResolver.openOutputStream(uri, "wt")!!.use { o -> c.file.inputStream().use { it.copyTo(o) } } }.isSuccess
                .also { if (!it) runCatching { DocumentsContract.deleteDocument(ctx.contentResolver, uri) } } }
            bad = !ok; told = if (ok) "Saved." else "The copy could not be saved there. Try another place."
        }
    }
    Text(if (m.plain) "Hidden details are removed" else "Your safe copy is ready", Modifier.asHeading().announced(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    if (m.plain) Text("ShieldLark opened the new copy again and found no place, date, phone model or other hidden details in it. ShieldLark did not look at what you can see in it, and covered nothing.")
    else if (!m.covered) Text("ShieldLark opened the new copy again and found no hidden details in it. You covered nothing, so everything you see in it can be read.")
    else {
        Text("ShieldLark opened the new copy again. Every box is solid black, and no hidden details were found in the file.")
        Text("ShieldLark also read the copy and looked for the covered text in other places. It did not find it written the same way, except where you left it open. It does not search for very short text such as a 3-digit code, for the last digits of a number, or for what was under boxes you drew yourself.")
    }
    Text(MISS, fontWeight = FontWeight.SemiBold)

    val count = if (m.isPdf) m.copies.firstOrNull()?.pages ?: 0 else m.copies.size
    val at = m.page.coerceIn(0, (count - 1).coerceAtLeast(0))
    PagePicker(at, count, { m.page = it }, null)
    Picture(at, { m.finished(it) }) { PageBoard(it, "The new copy, page ${at + 1}", emptyList(), false, {}, {}) }

    told?.let { Text(it, Modifier.announced(bad), color = if (bad) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface) }
    Button({ if (!share(ctx, m.copies)) { bad = true; told = "Nothing on this phone can take this file, or the copy is gone. Make it again." } }, Modifier.fillMaxWidth()) { Text("Share the copy") }
    fun saveAs(i: Int) { saving = i; val c = m.copies[i]; runCatching { save.launch(c.mime to c.file.name) }.onFailure { saving = -1; bad = true; told = "No file picker is available on this phone." } }
    if (m.isPdf || count == 1) OutlinedButton({ saveAs(0) }, Modifier.fillMaxWidth()) { Text("Save the copy") }
    else OutlinedButton({ saveAs(at) }, Modifier.fillMaxWidth()) { Text("Save photo ${at + 1}") }
    if (!m.plain) TextButton({ m.change() }) { Text("Change what is covered") }
    TextButton({ m.restart() }) { Text("Start over") }
    Text("ShieldLark deletes its own copies after about ${SafeFiles.KEEP_HOURS} hours. The original on your phone still has everything in it.", style = MaterialTheme.typography.bodySmall)
}

/** Save dialog that knows the kind of file. */
private object SaveAs : ActivityResultContract<Pair<String, String>, Uri?>() {
    override fun createIntent(context: Context, input: Pair<String, String>) = Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(input.first).putExtra(Intent.EXTRA_TITLE, input.second)
    override fun parseResult(resultCode: Int, intent: Intent?): Uri? = if (resultCode == android.app.Activity.RESULT_OK) intent?.data else null
}

private fun share(ctx: Context, copies: List<Copy>): Boolean = runCatching {
    if (copies.isEmpty() || copies.any { !it.file.exists() }) return false
    val uris = copies.map { SafeFiles.uri(ctx, it.file) }
    val type = copies.map { it.mime }.distinct().singleOrNull() ?: "image/*"
    val i = if (uris.size == 1) Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_STREAM, uris[0]) else Intent(Intent.ACTION_SEND_MULTIPLE).putParcelableArrayListExtra(Intent.EXTRA_STREAM, ArrayList(uris))
    i.setType(type).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    i.clipData = ClipData.newRawUri("", uris[0]).apply { uris.drop(1).forEach { addItem(ClipData.Item(it)) } }
    // Vigil itself is no place to send the copy to.
    val own = arrayOf("app.vigil.security.safeshare.SafeShareActivity", "app.vigil.security.ui.screens.ScanFileActivity").map { ComponentName(ctx.packageName, it) }.toTypedArray()
    ctx.startActivity(Intent.createChooser(i, tr("Share the copy")).putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS, own).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
    true
}.getOrDefault(false)
