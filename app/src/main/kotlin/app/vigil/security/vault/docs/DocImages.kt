package app.vigil.security.vault.docs

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.graphics.Paint
import com.google.android.gms.tasks.Tasks
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.nio.ByteBuffer
import java.util.concurrent.TimeUnit
import kotlin.math.max

/** Picture work for scanned pages, in memory only. Everything here takes time: never on the main thread. */
internal object DocImages {
    const val NO_MEMORY = "There is not enough free memory for this picture. Close some apps and try again."
    /** The photo as it is kept until its page is finished: about 260 dots per inch on a letter-size page. */
    const val PHOTO_SIDE = 3000

    /** Upright, at most [limit] on the longer side. Throws when it is not a picture. */
    fun decode(bytes: ByteArray, limit: Int): Bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { d, info, _ ->
        d.allocator = ImageDecoder.ALLOCATOR_SOFTWARE; d.isMutableRequired = true
        val side = max(info.size.width, info.size.height)
        if (side > limit) d.setTargetSize(max(1, info.size.width * limit / side), max(1, info.size.height * limit / side))
    }

    fun jpeg(b: Bitmap, quality: Int): ByteArray {
        val out = PagePdf.Wiped(b.width * b.height / 4 + 4096)
        check(b.compress(Bitmap.CompressFormat.JPEG, quality, out)) { "Could not save the picture" }
        return out.toByteArray().also { out.wipe() }
    }

    /** Overwrites the picture before it is given back. */
    fun drop(b: Bitmap?) { if (b == null || b.isRecycled) return; if (b.isMutable) runCatching { b.eraseColor(0) }; b.recycle() }

    fun edges(b: Bitmap): Corners? {
        val scale = 200f / max(b.width, b.height)
        val w = max(1, (b.width * scale).toInt()); val h = max(1, (b.height * scale).toInt())
        // Halving step by step averages the dots; one big jump would pick single ones and turn print into false edges.
        var small = b
        while (small.width / 2 > w) { val next = Bitmap.createScaledBitmap(small, small.width / 2, max(1, small.height / 2), true); if (small !== b) drop(small); small = next }
        val last = Bitmap.createScaledBitmap(small, w, h, true); if (small !== b && last !== small) drop(small)
        val px = IntArray(w * h); last.getPixels(px, 0, w, 0, 0, w, h); if (last !== b) drop(last)
        for (i in px.indices) { val p = px[i]; px[i] = ((p shr 16 and 255) * 77 + (p shr 8 and 255) * 150 + (p and 255) * 29) shr 8 }
        return EdgeGuess.find(px, w, h).also { px.fill(0) }
    }

    /** The page inside [c], straight. [clear]: even light, white paper, gray print. */
    fun page(photo: ByteArray, c: Corners, clear: Boolean): Bitmap {
        val src = decode(photo, PHOTO_SIDE)
        try {
            val (w, h) = PageShape.size(c, src.width, src.height, PagePdf.STEPS[0].first)
            val m = requireNotNull(PageShape.map(c, src.width, src.height, w, h)) { "These corners can't be straightened. Move them and try again." }
            val out = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            Canvas(out).apply { drawColor(Color.WHITE); drawBitmap(src, Matrix().apply { setValues(m) }, Paint(Paint.FILTER_BITMAP_FLAG or Paint.ANTI_ALIAS_FLAG)) }
            if (clear) clearer(out)
            return out
        } finally { drop(src) }
    }

    private fun clearer(b: Bitmap) {
        val c = ClearPage(b.width, b.height); val row = IntArray(b.width)
        for (y in 0 until b.height) { b.getPixels(row, 0, b.width, 0, y, b.width, 1); c.measure(row, y) }
        for (y in 0 until b.height) { b.getPixels(row, 0, b.width, 0, y, b.width, 1); c.clear(row, y); b.setPixels(row, 0, b.width, 0, y, b.width, 1) }
        row.fill(0)
    }

    /** The pages as one file below the size a vault file may have: a JPEG for one page, a PDF for more. The input stays as it is. */
    fun file(pages: List<ByteArray>): ByteArray {
        var step = 0; var now = pages
        try {
            while (true) {
                step = PagePdf.next(now.sumOf { it.size.toLong() }, step) ?: break
                val (side, quality) = PagePdf.STEPS[step]
                val smaller = now.map { p -> val b = decode(p, side); try { jpeg(b, quality) } finally { drop(b) } }
                if (now !== pages) now.forEach { it.fill(0) }
                now = smaller
            }
            return if (now.size == 1) now[0].copyOf() else PagePdf.write(now)
        } finally { if (now !== pages) now.forEach { it.fill(0) } }
    }

    // ---- Reading ------------------------------------------------------------------------------------------------------------

    class Words(val lines: List<PrintLine>, val codes: List<String>, /** The text reader did not run, so nothing found means nothing. */ val failed: Boolean)

    /** Print and the license barcode, read on the phone. */
    fun words(b: Bitmap): Words {
        var failed = false
        val lines = try {
            val reader = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
            try {
                val w = b.width.toFloat(); val h = b.height.toFloat()
                Tasks.await(reader.process(InputImage.fromBitmap(b, 0)), 30, TimeUnit.SECONDS).textBlocks.flatMap { it.lines }
                    .mapNotNull { l -> l.boundingBox?.let { r -> PrintLine(l.text, r.left / w, r.top / h, r.right / w, r.bottom / h) } }.sortedBy { it.top }
            } finally { reader.close() }
        } catch (e: Exception) { app.vigil.security.core.CrashReporter.recordCaught("DocImages.words", e); failed = true; emptyList() } catch (_: OutOfMemoryError) { failed = true; emptyList() }
        return Words(lines, runCatching { barcode(b) }.getOrNull()?.let(::listOf) ?: emptyList(), failed)
    }

    private fun barcode(b: Bitmap): String? {
        val hints = mapOf(DecodeHintType.TRY_HARDER to true, DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.PDF_417))
        for (scale in intArrayOf(1, 2)) {
            val w = b.width / scale; val h = b.height / scale; if (w < 200 || h < 100) break
            val small = if (scale == 1) b else Bitmap.createScaledBitmap(b, w, h, true)
            val px = IntArray(w * h); small.getPixels(px, 0, w, 0, 0, w, h); if (small !== b) drop(small)
            // "Not found" is an exception in this library.
            val text = runCatching { MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(w, h, px))), hints).text }.getOrNull()
            px.fill(0)
            if (text != null) return text
        }
        return null
    }
}
