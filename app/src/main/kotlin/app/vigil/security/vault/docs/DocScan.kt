package app.vigil.security.vault.docs

import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.LocalDate

/** One finished page. [jpeg] is overwritten when the page is dropped. */
internal class DocPage(val jpeg: ByteArray, val thumb: Bitmap, val words: DocImages.Words) { fun wipe() { jpeg.fill(0); DocImages.drop(thumb) } }

internal enum class ScanStep { CAMERA, CORNERS, PAGE, PAGES, DETAILS }

/**
 * A scan that is going on. Everything is in memory and nowhere else: it survives turning the phone and a phone call, waits a while
 * when the vault locks, and is gone when Android ends Vigil. [target] is the item it was started from, or null for a new one.
 */
internal class ScanSession(val target: String?) {
    var step by mutableStateOf(ScanStep.CAMERA)
    var busy by mutableStateOf<String?>(null)
    var problem by mutableStateOf<String?>(null)
    /** Counts the jobs, so that one that ends does not clear the message of the next. */
    var turn = 0

    /** The photo of the page being worked on. */
    var photo: ByteArray? = null
    var view by mutableStateOf<Bitmap?>(null)
    var corners by mutableStateOf(Corners.WHOLE)
    var guessed by mutableStateOf(false)
    var clear by mutableStateOf(false)
    var page by mutableStateOf<Bitmap?>(null)

    val pages = mutableStateListOf<DocPage>()
    var pdf by mutableStateOf<ByteArray?>(null)
    var pdfWords: List<DocImages.Words> = emptyList()
    /** Something came from a file on the phone, so an original is still outside the vault. */
    var fromOutside by mutableStateOf(false)

    // The form.
    var reading by mutableStateOf<DocReader.Reading?>(null)
    var unread by mutableStateOf(false)
    var kind by mutableStateOf<DocKind?>(null)
    var into by mutableStateOf(target)
    var title by mutableStateOf("")
    val fields = mutableStateMapOf<String, String>()

    val hasWork get() = photo != null || pages.isNotEmpty() || pdf != null

    fun dropPhoto() { photo?.fill(0); photo = null; DocImages.drop(view.also { view = null }); DocImages.drop(page.also { page = null }) }
    fun wipe() {
        dropPhoto(); pages.forEach { it.wipe() }; pages.clear(); pdf?.fill(0); pdf = null; pdfWords = emptyList(); reading = null; fields.clear(); title = ""
    }
}

internal object DocScan {
    /** How long pages wait in memory while the vault is locked or Vigil is not on the screen. */
    const val WAIT_MS = 10 * 60_000L
    /** The scan screen keeps the vault open while someone lines up a page, but not for longer than this after the last touch. */
    const val KEEP_OPEN_MS = 5 * 60_000L

    var session by mutableStateOf<ScanSession?>(null)
        private set
    /** Something to tell the person once, on whichever vault screen they are. */
    class Note(val title: String, val text: String)
    var note by mutableStateOf<Note?>(null)
    /** An item to open in the vault: just saved here. */
    var openItem by mutableStateOf<String?>(null)

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val main = Handler(Looper.getMainLooper())
    private var deadline = 0L
    private val expire = Runnable { check() }

    fun start(target: String? = null) { end(); session = ScanSession(target) }
    fun end() { stopWaiting(); scope.coroutineContext.cancelChildren(); session?.wipe(); session = null }

    /** The vault screens that are open right now with the vault unlocked. Two can overlap for a moment when one replaces the other. */
    private val seen = HashSet<Any>()
    fun visible(screen: Any, yes: Boolean) { if (yes) seen += screen else seen -= screen; if (seen.isEmpty()) waiting() else here() }

    /** The scan is out of sight. Called again while already waiting, it does not start over. */
    private fun waiting() { if (session != null && deadline == 0L) { deadline = SystemClock.elapsedRealtime() + WAIT_MS; main.postDelayed(expire, WAIT_MS) } }
    private fun here() { if (!check()) stopWaiting() }
    private fun stopWaiting() { deadline = 0L; main.removeCallbacks(expire) }
    /** The timer stands still while the phone sleeps, so the clock is looked at again when somebody comes back. */
    private fun check(): Boolean {
        val s = session ?: return false
        if (deadline == 0L || SystemClock.elapsedRealtime() < deadline) return false
        val had = s.hasWork
        end(); if (had) note = Note("Scan not saved", "Your scan waited 10 minutes, so ShieldLark cleared it from memory. Nothing was saved. Please scan again.")
        return true
    }

    // ---- Work --------------------------------------------------------------------------------------------------------------

    private fun work(s: ScanSession, what: String, wrong: String = "That did not work. Try again.", block: suspend () -> Unit): Job? {
        if (s.busy != null) return null
        val turn = ++s.turn
        s.busy = what; s.problem = null
        return scope.launch {
            try { block() }
            catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (_: OutOfMemoryError) { s.problem = DocImages.NO_MEMORY }
            catch (e: IllegalArgumentException) { s.problem = e.message ?: wrong }
            catch (e: Exception) { CrashReporter.recordCaught("DocScan", e); s.problem = wrong }
            finally { if (s.turn == turn) s.busy = null }
        }
    }
    /** Runs off the main thread. What it made is dropped if the scan was ended meanwhile. */
    private suspend fun <T : Any> off(drop: (T) -> Unit, block: () -> T): T {
        var made: T? = null
        try { return withContext(Dispatchers.IO) { block().also { made = it } } } catch (e: kotlinx.coroutines.CancellationException) { made?.let(drop); throw e }
    }

    /** A photo from the camera, or a picture from the phone. */
    fun photo(s: ScanSession, bytes: ByteArray) {
        if (session !== s) { bytes.fill(0); return }
        if (work(s, "Looking for the edges…", "This is not a picture ShieldLark can open.") {
            class Shot(val photo: ByteArray, val view: Bitmap, val corners: Corners?)
            val shot = off<Shot>({ it.photo.fill(0); DocImages.drop(it.view) }) {
                val b = DocImages.decode(bytes, DocImages.PHOTO_SIDE)
                try {
                    val kept = DocImages.jpeg(b, 92); val corners = runCatching { DocImages.edges(b) }.getOrNull()
                    val scale = 1400f / maxOf(b.width, b.height, 1400)
                    val view = Bitmap.createScaledBitmap(b, maxOf(1, (b.width * scale).toInt()), maxOf(1, (b.height * scale).toInt()), true).let { if (it === b) b.copy(Bitmap.Config.ARGB_8888, true) else it }
                    Shot(kept, view, corners)
                } finally { DocImages.drop(b); bytes.fill(0) }
            }
            s.dropPhoto(); s.photo = shot.photo; s.view = shot.view; s.corners = shot.corners ?: Corners.WHOLE; s.guessed = shot.corners != null; s.clear = false
            s.step = ScanStep.CORNERS
        } == null) bytes.fill(0)
    }

    fun straighten(s: ScanSession, corners: Corners = s.corners, clear: Boolean = s.clear) {
        val photo = s.photo ?: return
        work(s, "Straightening the page…") {
            val out = off<Bitmap>({ DocImages.drop(it) }) { DocImages.page(photo, corners, clear) }
            DocImages.drop(s.page); s.page = out; s.corners = corners; s.clear = clear; s.step = ScanStep.PAGE
        }
    }

    fun keepPage(s: ScanSession) {
        val photo = s.photo ?: return; val shown = s.page ?: return
        work(s, "Reading the page on your phone…") {
            val p = off<DocPage>({ it.wipe() }) {
                val jpeg = DocImages.jpeg(shown, PagePdf.STEPS[0].second)
                // Print is read from the photo in color: "clearer" is made for the eye and can break up small letters.
                val read = if (s.clear) DocImages.page(photo, s.corners, false) else shown
                val words = try { DocImages.words(read) } finally { if (read !== shown) DocImages.drop(read) }
                val scale = 320f / maxOf(shown.width, shown.height)
                val thumb = Bitmap.createScaledBitmap(shown, maxOf(1, (shown.width * scale).toInt()), maxOf(1, (shown.height * scale).toInt()), true).let { if (it === shown) shown.copy(Bitmap.Config.ARGB_8888, true) else it }
                DocPage(jpeg, thumb, words)
            }
            s.pages += p; s.dropPhoto(); s.step = ScanStep.PAGES
        }
    }

    fun picked(ctx: Context, uri: Uri) {
        val s = session ?: return; val app = ctx.applicationContext
        if (s.busy != null) return
        work(s, "Opening the file…", "This file could not be opened.") {
            val bytes = withContext(Dispatchers.IO) { read(app, uri) }
            if (session !== s) { bytes.fill(0); return@work }
            if (bytes.size > 4 && String(bytes, 0, 4, Charsets.ISO_8859_1) == "%PDF") {
                if (s.pages.isNotEmpty() || s.photo != null) { bytes.fill(0); throw IllegalArgumentException("A PDF is saved on its own. Finish or discard this scan first.") }
                if (bytes.size > MAX_FILE) { bytes.fill(0); throw IllegalArgumentException("Files up to 10 MB can go into the vault.") }
                s.busy = "Reading the page on your phone…"
                s.pdfWords = withContext(Dispatchers.IO) { pdfWords(app, bytes) }
                s.fromOutside = true; s.pdf = bytes; s.busy = null; details(s)
            } else { s.busy = null; s.fromOutside = true; photo(s, bytes) }
        }
    }
    private const val MAX_FILE = 10 * 1024 * 1024
    private const val MAX_PICTURE = 40 * 1024 * 1024
    /** The error of another app can name the file, so it is not passed on to any report. */
    private fun read(ctx: Context, uri: Uri): ByteArray = try { copy(ctx, uri) } catch (e: IllegalArgumentException) { throw e } catch (_: Exception) { throw IllegalArgumentException("This file could not be opened.") }
    private fun copy(ctx: Context, uri: Uri): ByteArray = ctx.contentResolver.openInputStream(uri)?.use { input ->
        val out = PagePdf.Wiped(512 * 1024); val buf = ByteArray(64 * 1024)
        while (true) { val n = input.read(buf); if (n < 0) break; require(out.size() + n <= MAX_PICTURE) { "This file is too large." }; out.write(buf, 0, n) }
        require(out.size() > 0) { "This file is empty." }
        out.toByteArray().also { out.wipe() }
    } ?: throw IllegalArgumentException("This file could not be opened.")

    /** The first pages, which hold what a form needs. A PDF with a password is saved as it is and not read. */
    private fun pdfWords(ctx: Context, bytes: ByteArray): List<DocImages.Words> = try {
        MemoryPdf(ctx, bytes.copyOf()).use { p -> (0 until minOf(3, p.pages)).mapNotNull { i -> p.page(i, 2000)?.let { b -> try { DocImages.words(b) } finally { DocImages.drop(b) } } } }
    } catch (_: Exception) { listOf(DocImages.Words(emptyList(), emptyList(), true)) } catch (_: OutOfMemoryError) { listOf(DocImages.Words(emptyList(), emptyList(), true)) }

    fun details(s: ScanSession) {
        val words = if (s.pdf != null) s.pdfWords else s.pages.map { it.words }
        s.reading = DocReader.read(words.map { it.lines }, words.flatMap { it.codes }, LocalDate.now())
        s.unread = words.any { it.failed }
        s.step = ScanStep.DETAILS
    }

    fun save(s: ScanSession) {
        val into = s.into; val kind = into?.let { id -> VaultStore.items.value.firstOrNull { it.id == id } }?.let(DocItems::kind) ?: s.kind ?: DocKind.OTHER; val title = s.title; val typed = s.fields.toMap(); val pdf = s.pdf; val pages = s.pages.map { it.jpeg }
        if (!VaultStore.unlocked.value) return   // the unlock form comes up by itself, and the scan waits behind it
        work(s, "Encrypting…", "The document could not be saved. Try again.") {
            val saved = withContext(Dispatchers.IO) {
                val bytes = pdf ?: DocImages.file(pages)
                val file = try { VaultStore.addAttachment(bytes, DocItems.fileName(kind, LocalDate.now(), pdf != null || pages.size > 1)) } finally { if (bytes !== pdf) bytes.fill(0) }
                val item = if (into == null) DocItems.build(kind, title, typed, "", file) else null
                val ok = if (item != null) VaultStore.upsert(item) else VaultStore.change(into!!) { DocItems.addTo(it, typed, file) }
                if (!ok) { val why = VaultStore.lastError; runCatching { VaultStore.removeAttachment(file) }; throw IllegalArgumentException(why ?: "The document could not be saved.") }
                item?.id ?: into!!
            }
            EventLog.add(EventKind.VAULT, Severity.INFO, "Document added to the vault", "Stored encrypted on this phone")
            if (s.fromOutside) note = OUTSIDE
            // Not end(): that would cancel this very job.
            stopWaiting(); s.wipe(); if (session === s) session = null
            openItem = saved
        }
    }

    val OUTSIDE = Note("Saved", "Saved in the vault. The original is still on your phone, outside the vault, where other apps may be able to open it. ShieldLark never deletes it for you: once you have checked the copy in the vault, delete the original yourself, also from the trash.")
}
