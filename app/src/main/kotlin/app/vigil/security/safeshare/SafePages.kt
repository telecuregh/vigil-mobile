package app.vigil.security.safeshare

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorSpace
import android.graphics.ImageDecoder
import android.graphics.Paint
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import androidx.exifinterface.media.ExifInterface
import com.google.android.gms.tasks.Tasks
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.util.concurrent.TimeUnit
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

/** Opens, reads, paints and saves pages. Everything here blocks: never on the main thread. */
internal object SafePages {
    const val MAX_PAGES = 100
    /** What is read is what is saved: a page is read at the very size of the copy, so the copy cannot show more than Vigil saw. */
    const val PIXELS = 8_000_000
    /** For "Only remove hidden details", where nothing has to be read. */
    const val PIXELS_PLAIN = 16_000_000
    const val PIXELS_PDF = 4_500_000
    const val PIXELS_SCREEN = 2_500_000
    private const val MOST_PIXELS = 260_000_000L

    /**
     * The picture upright, on white, as plain pixels in a new bitmap. The new bitmap matters: a photo made for bright screens carries a second
     * picture (gain map) that Android would save along with it, and that one still shows what was covered.
     */
    fun photo(f: File, pixels: Int): Bitmap {
        val read = try {
            ImageDecoder.decodeBitmap(ImageDecoder.createSource(f)) { d, info, _ ->
                val w = info.size.width; val h = info.size.height
                if (w.toLong() * h > MOST_PIXELS) throw CannotUse("This picture is too large for ShieldLark. Crop it or make it smaller first.")
                d.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                d.setTargetColorSpace(ColorSpace.get(ColorSpace.Named.SRGB))
                val s = min(sqrt(pixels.toDouble() / (w.toDouble() * h)), 16_000.0 / max(w, h))
                if (s < 1) d.setTargetSize(max(1, (w * s).toInt()), max(1, (h * s).toInt()))
            }
        } catch (e: CannotUse) { throw e } catch (_: Exception) { throw CannotUse("ShieldLark could not open this picture. It may be damaged, or not a picture.") }
        try {
            val flat = Bitmap.createBitmap(read.width, read.height, Bitmap.Config.ARGB_8888, false)
            Canvas(flat).apply { drawColor(Color.WHITE); drawBitmap(read, 0f, 0f, null) }
            return flat
        } finally { read.recycle() }
    }

    class Pdf(f: File) : Closeable {
        private val r: PdfRenderer
        init {
            val fd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
            r = try { PdfRenderer(fd) } catch (e: Throwable) { runCatching { fd.close() }
                throw CannotUse(if (e is SecurityException) "This PDF is locked with a password. Save a copy without the password and choose that one." else "This PDF is damaged or protected with a password, so ShieldLark can't open it.") }
        }
        val pages get() = r.pageCount
        class Page(val bitmap: Bitmap, val pw: Float, val ph: Float)
        fun page(i: Int, pixels: Int = PIXELS_PDF): Page = r.openPage(i).use { p ->
            val pw = max(1, p.width).toFloat(); val ph = max(1, p.height).toFloat()
            // About 200 dots per inch on a letter page: small print stays readable. Very large sheets get what the memory allows.
            val s = min(min(200f / 72f, sqrt(pixels / (pw * ph))), 12_000f / max(pw, ph))
            val b = Bitmap.createBitmap(max(1, (pw * s).toInt()), max(1, (ph * s).toInt()), Bitmap.Config.ARGB_8888, false)
            b.eraseColor(Color.WHITE)
            try { p.render(b, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY) } catch (e: Throwable) { b.recycle(); throw e }
            Page(b, pw, ph)
        }
        override fun close() { runCatching { r.close() } }
    }

    class Reader : Closeable {
        private val client = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
        override fun close() { runCatching { client.close() } }

        fun words(b: Bitmap): List<SafeWord> {
            val short = min(b.width, b.height); val long = max(b.width, b.height)
            if (short < 32) return emptyList() // Too small for the reader, and for letters.
            if (long <= 3 * short) return piece(b, 0, 0, 0, b)
            // A long screenshot is read in overlapping pieces, because the reader loses small letters in very long pictures.
            val out = ArrayList<SafeWord>(); val step = (short * 1.7f).toInt(); var at = 0
            while (true) {
                val size = min(short * 2, long - at); val tall = b.height >= b.width
                val cut = if (tall) Bitmap.createBitmap(b, 0, at, b.width, size) else Bitmap.createBitmap(b, at, 0, size, b.height)
                val got = try { piece(cut, if (tall) 0 else at, if (tall) at else 0, (out.maxOfOrNull { it.line } ?: -1) + 1, b) } finally { if (cut !== b) cut.recycle() }
                // The overlap is seen twice.
                out += got.filter { g -> out.none { o -> o.text == g.text && o.area.shared(g.area) > 0.5f * g.area.size } }
                if (at + size >= long) return out
                at += step
            }
        }

        private fun piece(b: Bitmap, x: Int, y: Int, line: Int, whole: Bitmap): List<SafeWord> {
            if (b.width < 32 || b.height < 32) return emptyList()
            var n = line
            return Tasks.await(client.process(InputImage.fromBitmap(b, 0)), 60, TimeUnit.SECONDS).textBlocks.flatMap { it.lines }.flatMap { l ->
                val no = n++
                l.elements.mapNotNull { e -> e.boundingBox?.let { r ->
                    SafeWord(e.text, Area((r.left + x).coerceAtLeast(0).toFloat(), (r.top + y).coerceAtLeast(0).toFloat(), (r.right + x).coerceAtMost(whole.width).toFloat(), (r.bottom + y).coerceAtMost(whole.height).toFloat()), no) } }
            }
        }

        fun codes(b: Bitmap, stopped: () -> Boolean): List<CodeSpot> {
            // Codes are made to be read from afar: a smaller picture is enough and much faster.
            val s = min(1.0, sqrt(3_000_000.0 / (b.width.toDouble() * b.height))); val w = max(1, (b.width * s).toInt()); val h = max(1, (b.height * s).toInt())
            val small = if (s < 1) Bitmap.createScaledBitmap(b, w, h, true) else b
            val gray = ByteArray(w * h); val row = IntArray(w)
            try { for (y in 0 until h) { small.getPixels(row, 0, w, 0, y, w, 1); for (x in 0 until w) { val c = row[x]; gray[y * w + x] = (((c shr 16 and 255) * 77 + (c shr 8 and 255) * 150 + (c and 255) * 29) shr 8).toByte() } } }
            finally { if (small !== b) small.recycle() }
            return CodeFinder.find(CodeFinder.Gray(gray, w, h), stopped).map { it.copy(area = Area((it.area.left / s).toFloat(), (it.area.top / s).toFloat(), (it.area.right / s).toFloat(), (it.area.bottom / s).toFloat())) }
        }
    }

    /** Solid black, no soft edge, painted into the pixels before they are saved. Nothing of what was there is kept. */
    fun paint(b: Bitmap, boxes: List<Area>) {
        val c = Canvas(b); val p = Paint().apply { color = Color.BLACK; style = Paint.Style.FILL; isAntiAlias = false }
        for (a in boxes) { val x = SafeAreas.pixels(a, b.width, b.height); c.drawRect(x[0].toFloat(), x[1].toFloat(), x[2].toFloat(), x[3].toFloat(), p) }
    }

    /** Looks at the finished copy: is every box really black? A few pixels at the edge may take color from their neighbors when saved as JPEG. */
    fun allDark(b: Bitmap, boxes: List<Area>): Boolean = boxes.all { a ->
        val x = SafeAreas.pixels(a, b.width, b.height)
        val ex = if (x[2] - x[0] > 40) 16 else (x[2] - x[0]) / 3; val ey = if (x[3] - x[1] > 40) 16 else (x[3] - x[1]) / 3
        val w = x[2] - x[0] - 2 * ex; val row = IntArray(w)
        (x[1] + ey until x[3] - ey).all { y -> b.getPixels(row, 0, w, x[0] + ex, y, w, 1); SafeCheck.dark(row) }
    }

    fun bytes(b: Bitmap, png: Boolean): ByteArray {
        val out = ByteArrayOutputStream(b.width * b.height / 6 + 1024)
        if (!b.compress(if (png) Bitmap.CompressFormat.PNG else Bitmap.CompressFormat.JPEG, if (png) 100 else 92, out)) throw CannotUse("Android could not save the new picture.")
        val raw = out.toByteArray()
        return if (png) CleanBytes.cleanPng(raw) else CleanBytes.cleanJpeg(raw)
    }

    /** Place, time and phone, for the screen only. */
    fun details(f: File): List<String> {
        val out = ArrayList<String>()
        runCatching {
            val x = ExifInterface(f)
            fun get(tag: String) = x.getAttribute(tag)?.trim()?.filter { !it.isISOControl() }?.take(80)?.ifEmpty { null }
            x.latLong?.let { out += "The place it was taken: ${String.format(java.util.Locale.US, "%.4f, %.4f", it[0], it[1])}" }
            (get(ExifInterface.TAG_DATETIME_ORIGINAL) ?: get(ExifInterface.TAG_DATETIME))?.let { out += "When it was taken: $it" }
            listOfNotNull(get(ExifInterface.TAG_MAKE), get(ExifInterface.TAG_MODEL)).joinToString(" ").ifEmpty { null }?.let { out += "The phone or camera: $it" }
            listOfNotNull(get(ExifInterface.TAG_BODY_SERIAL_NUMBER), get(ExifInterface.TAG_LENS_SERIAL_NUMBER)).firstOrNull()?.let { out += "The camera's serial number: $it" }
            listOfNotNull(get(ExifInterface.TAG_ARTIST), get(ExifInterface.TAG_CAMERA_OWNER_NAME), get(ExifInterface.TAG_COPYRIGHT)).firstOrNull()?.let { out += "The owner's name: $it" }
            get(ExifInterface.TAG_SOFTWARE)?.let { out += "The program or phone version: $it" }
            if (x.hasThumbnail()) out += HiddenParts.Hidden.THUMBNAIL.words
        }
        runCatching { HiddenParts.picture(f.readBytes()).forEach { out += it.words } }
        return out.distinct()
    }

    fun pdfDetails(f: File): List<String> = runCatching {
        // The start and the end: the list of parts stands at the end of the file.
        val part = 3_000_000L
        val text = f.inputStream().use { s -> val a = s.readUpTo(part.toInt()); val rest = f.length() - a.size
            String(a, Charsets.ISO_8859_1) + if (rest > 0) { var skip = max(0L, rest - part); while (skip > 0) { val k = s.skip(skip); if (k <= 0) break; skip -= k }; "\nendstream\n" + String(s.readUpTo(part.toInt()), Charsets.ISO_8859_1) } else "" }
        HiddenParts.pdf(text).map { it.words }
    }.getOrDefault(emptyList())

    fun java.io.InputStream.readUpTo(n: Int): ByteArray { val o = ByteArrayOutputStream(); val b = ByteArray(64 * 1024); while (o.size() < n) { val k = read(b, 0, min(b.size, n - o.size())); if (k < 0) break; o.write(b, 0, k) }; return o.toByteArray() }

    /** Reads the finished photo as a stranger would. Null when nothing hidden is in it. */
    fun hiddenLeft(f: File, bytes: ByteArray): String? {
        CleanBytes.leftovers(bytes).firstOrNull()?.let { return it }
        val x = ExifInterface(f)
        return listOf(ExifInterface.TAG_GPS_LATITUDE, ExifInterface.TAG_GPS_LONGITUDE, ExifInterface.TAG_MAKE, ExifInterface.TAG_MODEL, ExifInterface.TAG_DATETIME, ExifInterface.TAG_DATETIME_ORIGINAL,
            ExifInterface.TAG_ARTIST, ExifInterface.TAG_SOFTWARE, ExifInterface.TAG_XMP, ExifInterface.TAG_USER_COMMENT, ExifInterface.TAG_IMAGE_DESCRIPTION).firstOrNull { !x.getAttribute(it).isNullOrBlank() }
    }
}
