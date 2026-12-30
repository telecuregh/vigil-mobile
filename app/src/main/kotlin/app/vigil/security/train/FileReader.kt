package app.vigil.security.train

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import android.os.Build
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import app.vigil.security.core.CrashReporter
import app.vigil.security.lookat.LookReader
import com.google.android.gms.tasks.Tasks
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import java.io.File
import java.util.concurrent.TimeUnit

/** Opens a file the person chose and reads its words on this phone. Blocking: never on the main thread. */
internal object FileReader {
    private const val MAX_BYTES = 40 * 1024 * 1024
    private const val MAX_PDF = 200 * 1024 * 1024L
    private const val MAX_PAGES = 1_500
    private const val MAX_PICTURES = 200

    fun name(ctx: Context, uri: Uri): String = runCatching {
        ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { if (it.moveToFirst()) it.getString(0) else null }
    }.getOrNull()?.replace(Regex("[\\p{Cntrl}/]"), " ")?.trim()?.take(120)?.ifEmpty { null } ?: "File"

    /** [page]: how far it is, for files with pages. [stopped]: the person pressed Stop. */
    fun read(ctx: Context, uri: Uri, name: String, stopped: () -> Boolean, page: (Int, Int) -> Unit): Found {
        val mime = runCatching { ctx.contentResolver.getType(uri) }.getOrNull().orEmpty().lowercase()
        val head = open(ctx, uri).use { s -> val b = ByteArray(4096); var n = 0; while (n < b.size) { val k = s.read(b, n, b.size - n); if (k < 0) break; n += k }; b.copyOf(n) }
        if (head.isEmpty()) throw Unreadable("This file is empty.")
        val kind = DocText.kind(name, mime, head)
        val found = when (kind) {
            DocText.Kind.PDF -> pdf(ctx, uri, stopped, page).let { (t, cut) -> Findings.of(name, DocText.Read(t), DocText.Kind.TEXT, cut) }
            DocText.Kind.PICTURE -> Findings.of(name, DocText.Read(runCatching { LookReader.read(ctx, uri).text }.getOrElse { throw Unreadable("I could not open this picture.") }), DocText.Kind.TEXT)
            else -> Findings.of(name, DocText.read(kind, bytes(ctx, uri)), kind)
        }
        if (found.examples.isEmpty() && found.letters < 20) throw Unreadable("I found no words in this file.")
        return found
    }

    private fun open(ctx: Context, uri: Uri) = runCatching { ctx.contentResolver.openInputStream(uri) }.getOrNull() ?: throw Unreadable("I could not open this file. Download it to your phone first, then choose it again.")

    private fun bytes(ctx: Context, uri: Uri): ByteArray = open(ctx, uri).use { s ->
        val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(64 * 1024)
        while (true) { val k = s.read(buf); if (k < 0) break; if (out.size() + k > MAX_BYTES) throw Unreadable("This file is too large for me to read."); out.write(buf, 0, k) }
        out.toByteArray()
    }

    /** The letters a PDF carries, or, on a page that is only a picture (a scan) and on older Androids, the words read from it. */
    private fun pdf(ctx: Context, uri: Uri, stopped: () -> Boolean, page: (Int, Int) -> Unit): Pair<String, String> {
        // A copy, because files that live online cannot be opened at any place. It is deleted right after.
        val copy = File.createTempFile("lesson", ".pdf", ctx.cacheDir)
        val reader = lazy { TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS) }
        try {
            open(ctx, uri).use { s -> copy.outputStream().use { out -> val buf = ByteArray(64 * 1024); var n = 0L
                while (true) { val k = s.read(buf); if (k < 0) break; n += k; if (n > MAX_PDF) throw Unreadable("This file is too large for me to read."); out.write(buf, 0, k) } } }
            val doc = try { PdfRenderer(ParcelFileDescriptor.open(copy, ParcelFileDescriptor.MODE_READ_ONLY)) }
                catch (_: SecurityException) { throw Unreadable("This PDF is locked with a password. Save a copy without the password and choose that one.") }
                catch (_: Exception) { throw Unreadable("This file is damaged or protected with a password, so I can't read it.") }
            doc.use { d ->
                val out = StringBuilder(); var pictures = 0; var missed = 0; var last = 0
                for (i in 0 until minOf(d.pageCount, MAX_PAGES)) {
                    if (stopped()) throw kotlinx.coroutines.CancellationException()
                    if (out.length > Findings.MAX_CHARS) break
                    page(i + 1, d.pageCount)
                    d.openPage(i).use { p ->
                        var words = if (Build.VERSION.SDK_INT >= 35) runCatching { p.textContents.joinToString("\n") { it.text } }.getOrDefault("") else ""
                        if (words.count(Char::isLetterOrDigit) < 20) {
                            if (pictures >= MAX_PICTURES) missed++ else { pictures++; words = runCatching { seen(p, reader.value) }.onFailure { CrashReporter.recordCaught("FileReader.page", it); missed++ }.getOrDefault("") }
                        }
                        out.append(unwrap(words)).append("\n\n")
                    }
                    last = i + 1
                }
                val note = listOfNotNull(if (last < d.pageCount) "It has ${d.pageCount} pages. I read the first $last." else null, if (missed > 0) "Pages I could not read: $missed" else null).joinToString(" ")
                return DocText.tidy(out.toString()) to note
            }
        } finally { copy.delete(); if (reader.isInitialized()) reader.value.close() }
    }

    private fun seen(p: PdfRenderer.Page, reader: com.google.mlkit.vision.text.TextRecognizer): String {
        // About 200 dots per inch: enough for small print.
        val scale = minOf(200f / 72f, 2_400f / maxOf(p.width, p.height))
        val bitmap = Bitmap.createBitmap(maxOf(1, (p.width * scale).toInt()), maxOf(1, (p.height * scale).toInt()), Bitmap.Config.ARGB_8888)
        try {
            bitmap.eraseColor(Color.WHITE)
            p.render(bitmap, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
            return Tasks.await(reader.process(InputImage.fromBitmap(bitmap, 0)), 60, TimeUnit.SECONDS).textBlocks.joinToString("\n\n") { it.text }
        } finally { bitmap.recycle() }
    }

    /** A PDF breaks lines where the page ends, not where a thought does. */
    internal fun unwrap(s: String): String {
        val lines = s.replace("\r\n", "\n").replace('\r', '\n').lines().map { it.trim() }
        val wide = lines.maxOfOrNull { it.length } ?: 0
        return buildString {
            for ((i, l) in lines.withIndex()) {
                append(l)
                val next = lines.getOrNull(i + 1) ?: break
                val goesOn = l.length >= wide * 0.6 && l.isNotEmpty() && next.isNotEmpty() && l.last() !in ".!?:;|" && !next[0].isUpperCase() && next[0] !in "•-*–" && !next[0].isDigit()
                if (goesOn && l.last() == '-' && l.length > 1 && l[l.length - 2].isLetter()) setLength(length - 1) else append(if (goesOn) ' ' else '\n')
            }
        }
    }
}
