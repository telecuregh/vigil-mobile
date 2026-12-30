package app.vigil.security.vault

import android.content.ComponentName
import android.graphics.Bitmap
import android.graphics.Color
import app.vigil.security.VigilApp
import com.google.zxing.client.android.Intents
import com.journeyapps.barcodescanner.ScanIntentResult
import com.journeyapps.barcodescanner.ScanOptions

/**
 * The camera side of authenticator codes: how the vault opens the QR scanner and how it draws a QR code.
 * Reading what was scanned is [OtpScan]; nothing in this file looks at the content.
 */
object OtpQr {
    /**
     * Options for the scanner the rest of the app already uses (ZXing Android Embedded, `ScanContract`): QR codes
     * only, no beep, orientation not locked by the library, exactly as the VPN and license scanners ask for it.
     * The library asks for the camera permission itself when the scanner opens.
     *
     * Two things differ because these QR codes carry secrets. The library is told not to save a picture of the
     * code. And when [OtpScanActivity] is declared in the manifest, the scan runs there, with screenshots and
     * screen recording blocked like the rest of the vault; if it is not declared, the library's own screen is used.
     */
    fun scanOptions(prompt: String): ScanOptions {
        val options = ScanOptions()
            .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            .setPrompt(prompt)
            .setBeepEnabled(false)
            .setOrientationLocked(false)
            .setBarcodeImageEnabled(false)
        if (secureScannerDeclared) options.setCaptureActivity(OtpScanActivity::class.java)
        return options
    }

    private val secureScannerDeclared: Boolean by lazy {
        runCatching {
            val app = VigilApp.instance
            app.packageManager.getActivityInfo(ComponentName(app, OtpScanActivity::class.java), 0)
            true
        }.getOrDefault(false)
    }

    /**
     * True when the scanner closed because the person did not allow the camera. The library reports that in the
     * intent it returns with a cancelled scan; a plain "back" has no such mark.
     */
    fun cameraRefused(result: ScanIntentResult): Boolean =
        result.contents == null && result.originalIntent?.hasExtra(Intents.Scan.MISSING_CAMERA_PERMISSION) == true

    /**
     * [text] as a QR code picture (see [OtpQrCode.draw]), or null when the text does not fit in a QR code.
     * The bitmap is mutable on purpose: the caller blanks it ([wipe]) when the code leaves the screen, because the
     * picture is the secret.
     */
    fun bitmap(text: String, size: Int = 720): Bitmap? {
        val picture = OtpQrCode.draw(text, size) ?: return null
        return try {
            val bmp = Bitmap.createBitmap(picture.side, picture.side, Bitmap.Config.ARGB_8888)
            bmp.setPixels(picture.pixels, 0, picture.side, 0, 0, picture.side, picture.side)
            bmp
        } catch (_: Throwable) {
            null   // no memory for the picture
        } finally {
            picture.pixels.fill(0)
        }
    }

    /** Overwrites a QR picture made by [bitmap]. Safe to call more than once. */
    fun wipe(bitmap: Bitmap?) {
        if (bitmap == null) return
        runCatching { if (!bitmap.isRecycled && bitmap.isMutable) bitmap.eraseColor(Color.WHITE) }
    }
}
