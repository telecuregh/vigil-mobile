package app.vigil.security.safeshare

import android.app.Application
import android.graphics.Bitmap
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.vigil.security.core.CrashReporter
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File

internal enum class Step { START, WORKING, READY, REVIEW, DONE }

/** A page to look at. [lines]: what was read, for covering a line without touching the picture. [problem]: why part of it was not read. */
internal data class SafePage(val source: Int, val index: Int, val lines: List<Pair<String, List<Area>>> = emptyList(), val problem: String? = null)

internal class Original(val file: File, val pdf: Boolean, val png: Boolean, val pages: Int, val details: List<String>)
internal class Copy(val file: File, val mime: String, val pages: Int)

/** Holds one job of "Safe to share" while the screen turns. Nothing here is written anywhere but the private work folder. */
internal class SafeShareModel(app: Application) : AndroidViewModel(app) {
    var step by mutableStateOf(Step.START); private set
    var doing by mutableStateOf(""); private set
    var part by mutableStateOf<Float?>(null); private set
    var error by mutableStateOf<String?>(null)
    var notice by mutableStateOf<String?>(null); private set
    var originals by mutableStateOf<List<Original>>(emptyList()); private set
    var pages by mutableStateOf<List<SafePage>>(emptyList()); private set
    val marks = mutableStateMapOf<Int, List<Mark>>()
    var page by mutableStateOf(0)
    /** Pages the person has had on the screen since the last search. */
    val looked = mutableStateMapOf<Int, Boolean>()
    var copies by mutableStateOf<List<Copy>>(emptyList()); private set
    /** The finished copies were only cleaned of hidden details; nothing was searched for. */
    var plain by mutableStateOf(false); private set
    /** Whether the finished copies have any box at all. */
    var covered by mutableStateOf(false); private set
    var received = false
    val isPdf get() = originals.firstOrNull()?.pdf == true

    private val ctx get() = getApplication<Application>()
    private var job: Job? = null
    private var work: File? = null
    private var nextId = 1
    /** Pages are opened by the job and by the picture on the screen, one at a time to spare memory. */
    private val one = Mutex()

    override fun onCleared() { job?.cancel(); val w = work; Thread { w?.deleteRecursively() }.start() }

    fun restart() { job?.cancel(); forget(); step = Step.START; error = null }
    private fun forget() {
        val w = work; work = null; Thread { w?.deleteRecursively() }.start()
        originals = emptyList(); pages = emptyList(); marks.clear(); looked.clear(); copies = emptyList(); page = 0; plain = false; notice = null
    }

    private fun run(back: Step, what: String, block: suspend () -> Unit) {
        job?.cancel(); error = null; notice = null; doing = what; part = null; step = Step.WORKING
        val mine = viewModelScope.launch(start = kotlinx.coroutines.CoroutineStart.LAZY) {
            try { block() }
            catch (e: CancellationException) { throw e }
            catch (e: CannotUse) { error = e.message; step = back }
            catch (_: OutOfMemoryError) { error = "This phone does not have enough free memory for this. Close other apps, or choose fewer or smaller files."; step = back }
            catch (e: Throwable) { CrashReporter.recordCaught("SafeShare", e); error = "Something went wrong, so no copy was made. Your original was not changed."; step = back }
        }
        job = mine; mine.start()
    }

    /** Back from the finished copy to the boxes. */
    fun change() { if (pages.isEmpty()) return; copies = emptyList(); page = page.coerceIn(0, pages.lastIndex); step = Step.REVIEW }

    /** Stops the work. What was reviewed stays. */
    fun stop() { job?.cancel(); step = when { originals.isEmpty() -> Step.START; pages.isEmpty() -> Step.READY; else -> Step.REVIEW }; if (step == Step.START) forget() }

    fun open(uris: List<Uri>) {
        forget()
        if (uris.isEmpty()) { step = Step.START; error = "No photo or PDF was shared."; return }
        if (uris.size > MAX_PHOTOS) { step = Step.START; error = "ShieldLark can do up to $MAX_PHOTOS photos at a time. Choose fewer."; return }
        run(Step.START, "Opening…") {
            val got = withContext(Dispatchers.IO) {
                val dir = SafeFiles.newWork(ctx); work = dir
                uris.mapIndexed { i, u ->
                    val f = SafeFiles.take(ctx, u, dir, i) { !isActive }
                    val head = with(SafePages) { f.inputStream().use { it.readUpTo(1024) } }
                    if (String(head, Charsets.ISO_8859_1).contains("%PDF-")) {
                        if (uris.size > 1) throw CannotUse("ShieldLark can do one PDF at a time.")
                        val n = SafePages.Pdf(f).use { it.pages }
                        if (n < 1) throw CannotUse("This PDF has no pages.")
                        if (n > SafePages.MAX_PAGES) throw CannotUse("This PDF has $n pages. ShieldLark can do up to ${SafePages.MAX_PAGES} at a time, so split it first.")
                        Original(f, true, false, n, SafePages.pdfDetails(f))
                    } else {
                        // Opened once now, so a file that is not a picture is refused here and not after the wait.
                        SafePages.photo(f, 40_000).recycle()
                        Original(f, false, head.size > 4 && head[0].toInt() == -119 && head[1].toInt() == 'P'.code, 1, SafePages.details(f))
                    }
                }
            }
            originals = got; step = Step.READY
        }
    }

    private fun load(p: SafePage, pixels: Int, pdf: SafePages.Pdf?): SafePages.Pdf.Page {
        val o = originals[p.source]
        if (!o.pdf) return SafePages.photo(o.file, pixels).let { SafePages.Pdf.Page(it, 0f, 0f) }
        return pdf?.page(p.index, pixels) ?: SafePages.Pdf(o.file).use { it.page(p.index, pixels) }
    }
    private fun pixels() = if (isPdf) SafePages.PIXELS_PDF else SafePages.PIXELS

    /** The page for the screen. Null when it can not be shown. */
    suspend fun picture(i: Int): Bitmap? = withContext(Dispatchers.IO) { one.withLock { pages.getOrNull(i)?.let { p -> runCatching { load(p, SafePages.PIXELS_SCREEN, null).bitmap }.getOrNull() } } }
    /** A page of the finished copy. */
    suspend fun finished(i: Int): Bitmap? = withContext(Dispatchers.IO) { one.withLock { runCatching {
        val c = copies.firstOrNull() ?: return@runCatching null
        if (c.mime == PDF) SafePages.Pdf(c.file).use { it.page(i, SafePages.PIXELS_SCREEN).bitmap } else SafePages.photo(copies[i].file, SafePages.PIXELS_SCREEN)
    }.getOrNull() } }

    fun search() = run(Step.READY, "Looking for private details…") {
        val list = originals.flatMapIndexed { s, o -> (0 until o.pages).map { SafePage(s, it) } }
        val found = HashMap<Int, List<Mark>>(); val read = ArrayList<SafePage>()
        withContext(Dispatchers.Default) {
            val pdf = if (isPdf) SafePages.Pdf(originals[0].file) else null
            try { SafePages.Reader().use { r ->
                list.forEachIndexed { i, p ->
                    ensureActive(); progress(i, list.size)
                    one.withLock {
                        val b = load(p, pixels(), pdf).bitmap
                        try {
                            val problems = ArrayList<String>()
                            val words = try { r.words(b) } catch (e: CancellationException) { throw e } catch (e: Exception) { CrashReporter.recordCaught("SafeShare.words", e); problems += "ShieldLark could not read the words on this page."; emptyList() }
                            val codes = try { r.codes(b) { !isActive } } catch (e: CancellationException) { throw e } catch (e: Exception) { CrashReporter.recordCaught("SafeShare.codes", e); problems += "ShieldLark could not look for QR codes and barcodes on this page."; emptyList() }
                            ensureActive()
                            found[i] = SafeCheck.marks(SafeRules.find(words, codes), b.width, b.height, nextId).also { nextId += it.size }
                            read += p.copy(lines = words.groupBy { it.line }.values.map { l -> l.joinToString(" ") { it.text } to SafeAreas.join(l.map { it.area }).map { SafeAreas.toParts(it, b.width, b.height) } },
                                problem = problems.joinToString(" ").ifEmpty { if (words.isEmpty()) "ShieldLark read no words on this page. Cover private things by hand." else null })
                        } finally { b.recycle() }
                    }
                }
            } } finally { pdf?.close() }
        }
        marks.clear(); marks.putAll(found); looked.clear(); page = 0; pages = read; step = Step.REVIEW
    }

    private suspend fun progress(i: Int, n: Int) = withContext(Dispatchers.Main.immediate) { part = if (n > 1) i / n.toFloat() else null }

    fun toggle(id: Int) = change { if (it.id == id) it.copy(on = !it.on) else it }
    fun remove(id: Int) { marks[page] = marks[page].orEmpty().filter { it.id != id } }
    fun cover(a: Area) { marks[page] = marks[page].orEmpty() + Mark(nextId++, PrivateKind.BY_HAND, "", listOf(a), true, true) }
    fun coverLine(i: Int, on: Boolean) { val (text, areas) = pages.getOrNull(page)?.lines?.getOrNull(i) ?: return
        marks[page] = marks[page].orEmpty().filter { !(it.kind == PrivateKind.LINE && it.areas == areas) } + if (on) listOf(Mark(nextId++, PrivateKind.LINE, text, areas, true, true)) else emptyList() }
    fun setKind(kind: PrivateKind, on: Boolean) { for (p in marks.keys.toList()) marks[p] = marks[p].orEmpty().map { if (it.kind == kind) it.copy(on = on) else it } }
    private fun change(f: (Mark) -> Mark) { marks[page] = marks[page].orEmpty().map(f) }

    /** [cover]: with the boxes. Otherwise only the hidden details go. The copy is offered only after it was opened and checked again. */
    fun make(cover: Boolean) = run(if (cover) Step.REVIEW else Step.READY, if (cover) "Making the safe copy…" else "Removing hidden details…") {
        val now = if (cover) pages else originals.flatMapIndexed { s, o -> (0 until o.pages).map { SafePage(s, it) } }
        val boxes = now.indices.map { if (cover) marks[it].orEmpty() else emptyList() }
        // Made and checked in the work folder. If Vigil is closed before the check, the next start deletes it.
        var out = withContext(Dispatchers.IO) { SafeFiles.newWork(ctx) }
        try {
            val made = withContext(Dispatchers.Default) { write(now, boxes, out, cover) }
            doing = "Checking the new copy…"; part = null
            val again = withContext(Dispatchers.Default) { check(made, boxes, cover) }
            if (again.isEmpty()) {
                SafeFiles.sweepLater(ctx)
                val ready = withContext(Dispatchers.IO) { SafeFiles.offer(ctx, out) }; out = ready
                copies = made.map { Copy(File(ready, it.file.name), it.mime, it.pages) }; covered = boxes.any { p -> p.any { it.on } }; plain = !cover; page = 0; step = Step.DONE; return@run }
            again.forEach { (p, m) -> marks[p] = marks[p].orEmpty() + m; looked.remove(p) }
            page = again.keys.min(); step = Step.REVIEW
            notice = "No copy was offered yet. When ShieldLark read the new copy, ${again.values.sumOf { it.size }} more private details could still be read. They are covered now. Look at them, then make the copy again."
            drop(out)
        } catch (e: Throwable) { drop(out); throw e }
    }
    private fun drop(f: File) { Thread { f.deleteRecursively() }.start() }

    private suspend fun write(now: List<SafePage>, boxes: List<List<Mark>>, dir: File, cover: Boolean): List<Copy> = withContext(Dispatchers.Default) {
        fun areas(i: Int) = boxes[i].filter { it.on }.flatMap { it.areas }
        try {
            if (isPdf) {
                val f = File(dir, "document.pdf")
                SafePages.Pdf(originals[0].file).use { pdf -> f.outputStream().buffered().use { s ->
                    val w = CleanBytes.PdfWriter(s)
                    now.forEachIndexed { i, p -> ensureActive(); progress(i, now.size)
                        one.withLock { val pg = load(p, pixels(), pdf)
                            try { SafePages.paint(pg.bitmap, areas(i)); w.page(SafePages.bytes(pg.bitmap, false), pg.bitmap.width, pg.bitmap.height, pg.pw, pg.ph) } finally { pg.bitmap.recycle() } } }
                    w.end()
                } }
                listOf(Copy(f, PDF, now.size))
            } else now.mapIndexed { i, p -> ensureActive(); progress(i, now.size)
                one.withLock {
                    val png = originals[p.source].png
                    // The name says nothing: the old one can hold a person's name or a date.
                    val f = File(dir, (if (now.size > 1) "photo-${i + 1}" else "photo") + if (png) ".png" else ".jpg")
                    val b = load(p, if (cover) pixels() else SafePages.PIXELS_PLAIN, null).bitmap
                    try { SafePages.paint(b, areas(i)); f.writeBytes(SafePages.bytes(b, png)) } finally { b.recycle() }
                    Copy(f, if (png) "image/png" else "image/jpeg", 1)
                } }
        } catch (_: java.io.IOException) { throw CannotUse("The new copy could not be written. Your phone may be out of space.") }
    }

    /** Opens the finished copy again. Throws when it must not be offered; gives back what else has to be covered. */
    private suspend fun check(made: List<Copy>, boxes: List<List<Mark>>, cover: Boolean): Map<Int, List<Mark>> = withContext(Dispatchers.Default) {
        fun bad(why: String): Nothing { CrashReporter.recordCaught("SafeShare.check", IllegalStateException(why)); throw CannotUse("The check of the new copy failed, so ShieldLark does not offer it. Your original was not changed. Try again.") }
        for (c in made) if (c.mime == PDF) c.file.inputStream().buffered().use { s -> CleanBytes.pdfLeftovers(s, c.pages).firstOrNull()?.let { bad("pdf $it") } }
            else SafePages.hiddenLeft(c.file, c.file.readBytes())?.let { bad("picture $it") }
        val out = HashMap<Int, List<Mark>>()
        val secrets = SafeCheck.secrets(boxes)
        val pdf = if (made[0].mime == PDF) SafePages.Pdf(made[0].file) else null
        try {
            if (pdf != null && pdf.pages != boxes.size) bad("page count")
            SafePages.Reader().use { r -> boxes.forEachIndexed { i, m ->
                ensureActive(); progress(i, boxes.size)
                one.withLock {
                    val b = pdf?.page(i)?.bitmap ?: SafePages.photo(made[i].file, SafePages.PIXELS_PLAIN)
                    try {
                        if (!SafePages.allDark(b, m.filter { it.on }.flatMap { it.areas })) bad("box not black")
                        if (cover) {
                            val words = try { r.words(b) } catch (e: Exception) { if (e is CancellationException) throw e; bad("words not read") }
                            val left = SafeCheck.left(words, r.codes(b) { !isActive }, m, secrets, b.width, b.height)
                            if (left.isNotEmpty()) out[i] = SafeCheck.marks(left.map { it.copy(on = true) }, b.width, b.height, nextId).also { nextId += it.size }
                        }
                    } finally { b.recycle() }
                }
            } }
        } finally { pdf?.close() }
        ensureActive()
        out
    }

    companion object { const val MAX_PHOTOS = 10; const val PDF = "application/pdf" }
}
