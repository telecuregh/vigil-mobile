package app.vigil.security.vault

import android.os.Bundle
import android.view.WindowManager
import com.journeyapps.barcodescanner.CaptureActivity

/**
 * The library's QR scanner with one change: the window is marked secure before anything is drawn.
 *
 * While someone scans a setup code, the camera preview shows the secret. Vigil's own screens already block
 * screenshots, screen recording and the recent-apps thumbnail (OverlayGuard.harden in MainActivity), but the
 * scanner is a separate activity from the library and would not. Everything else (camera, decoding, the
 * permission request, the result) is the library's.
 *
 * Used only when it is declared in the manifest; see [OtpQr.scanOptions].
 */
class OtpScanActivity : CaptureActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
    }
}
