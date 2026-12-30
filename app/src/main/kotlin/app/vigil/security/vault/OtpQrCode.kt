package app.vigil.security.vault

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/**
 * The picture of a QR code as plain numbers, drawn with the QR writer the app already ships (ZXing core).
 * Kept apart from [OtpQr] and free of Android classes so a unit test can read the very pixels the phone shows
 * back with a QR reader and check that the same authenticator code comes out.
 */
object OtpQrCode {
    const val BLACK: Int = 0xFF000000.toInt()
    const val WHITE: Int = 0xFFFFFFFF.toInt()

    /** A square picture: [side] pixels each way, [pixels] row by row as opaque black or white ARGB values. */
    class Picture(val side: Int, val pixels: IntArray)

    /**
     * [text] as a black-on-white QR code about [size] pixels wide, with the full four-module quiet zone so it
     * scans from a dark screen, and error correction level M so a photo of a screen still reads.
     * Returns null when the text does not fit in a QR code. The error itself is dropped: its message could quote the text.
     */
    fun draw(text: String, size: Int): Picture? = try {
        val hints = mapOf(EncodeHintType.MARGIN to 4, EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M)
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size, hints)
        // The writer never returns less than one pixel per module, so the result can be larger than asked for.
        val w = matrix.width
        val h = matrix.height
        val side = minOf(w, h)
        val pixels = IntArray(side * side)
        for (y in 0 until side) for (x in 0 until side) pixels[y * side + x] = if (matrix.get(x, y)) BLACK else WHITE
        Picture(side, pixels)
    } catch (_: Exception) {
        null
    }
}
