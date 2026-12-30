package app.vigil.security.lookat

import android.content.Context
import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.net.Uri
import com.google.android.gms.tasks.Tasks
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.QRCodeMultiReader
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.TimeUnit
import kotlin.math.max

/** Reads the words and codes in a picture, on the phone. Nothing here opens a network connection with the picture. */
object LookReader {
    private const val MAX_BYTES = 40 * 1024 * 1024
    /** Enough for small print on a letter-size page, small enough for a phone with little memory. */
    private const val MAX_SIDE = 2560

    class Read(
        val bytes: ByteArray,
        val text: String,
        val codes: List<String>,
        /** Readers that failed, in words for the screen. */
        val failed: List<String>,
        val lines: List<LookLine> = emptyList(),
    )

    /** The picture at a size a model can look at, upright. Blocking. */
    fun small(bytes: ByteArray, side: Int = 768): Bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { decoder, info, _ ->
        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
        val long = max(info.size.width, info.size.height)
        if (long > side) decoder.setTargetSize(max(1, info.size.width * side / long), max(1, info.size.height * side / long))
    }

    /** Blocking: call from a background thread. Throws with a readable message when the file is not a picture. */
    fun read(ctx: Context, uri: Uri): Read {
        val bytes = ctx.contentResolver.openInputStream(uri)?.use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(32 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                require(out.size() + n <= MAX_BYTES) { "That picture is too large." }
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } ?: throw IllegalArgumentException("Could not open the picture.")
        require(bytes.isNotEmpty()) { "No picture was taken." }
        // ImageDecoder turns the picture the way the camera held it (EXIF), which text reading depends on.
        val bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            val side = max(info.size.width, info.size.height)
            if (side > MAX_SIDE) decoder.setTargetSize(info.size.width * MAX_SIDE / side, info.size.height * MAX_SIDE / side)
        }
        val failed = ArrayList<String>()
        try {
            var lines = emptyList<LookLine>()
            val text = runCatching { words(bitmap).let { (t, l) -> lines = l; t } }.getOrElse { note("LookReader.words", it); failed += "Reading the words"; "" }
            val codes = runCatching { codes(bitmap) }.getOrElse { note("LookReader.codes", it); failed += "Reading QR codes"; emptyList() }
            return Read(bytes, text, codes, failed, lines)
        } finally {
            bitmap.recycle()
        }
    }

    private fun note(tag: String, t: Throwable) = app.vigil.security.core.CrashReporter.recordCaught(tag, t)

    private fun words(bitmap: Bitmap): Pair<String, List<LookLine>> {
        val recognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
        return try {
            val read = Tasks.await(recognizer.process(InputImage.fromBitmap(bitmap, 0)), 30, TimeUnit.SECONDS)
            val w = bitmap.width.toFloat(); val h = bitmap.height.toFloat(); var from = 0
            read.text to read.textBlocks.flatMap { it.lines }.mapNotNull { l ->
                val at = read.text.indexOf(l.text, from).takeIf { it >= 0 } ?: return@mapNotNull null; from = at + l.text.length
                l.boundingBox?.let { b -> LookLine(at, from, b.left / w, b.top / h, b.right / w, b.bottom / h) } }
        } finally {
            recognizer.close()
        }
    }

    private fun codes(bitmap: Bitmap): List<String> {
        val found = LinkedHashSet<String>()
        val hints = mapOf(DecodeHintType.TRY_HARDER to true, DecodeHintType.ALSO_INVERTED to true)
        // A code that fills a large photo often reads only after shrinking it.
        for (scale in intArrayOf(1, 2, 4)) {
            val w = bitmap.width / scale
            val h = bitmap.height / scale
            if (w < 50 || h < 50) break
            val small = if (scale == 1) bitmap else Bitmap.createScaledBitmap(bitmap, w, h, true)
            val pixels = IntArray(w * h)
            small.getPixels(pixels, 0, w, 0, 0, w, h)
            if (small !== bitmap) small.recycle()
            val binary = BinaryBitmap(HybridBinarizer(RGBLuminanceSource(w, h, pixels)))
            // "Not found" is an exception in this library.
            runCatching { QRCodeMultiReader().decodeMultiple(binary, hints).forEach { found += it.text } }
            if (found.isEmpty()) runCatching { found += MultiFormatReader().decode(binary, hints).text }
            if (found.isNotEmpty()) break
        }
        return found.take(5)
    }
}
