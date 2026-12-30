package app.vigil.security.safeshare

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.ui.theme.VigilTheme

/** "Safe to share" in Android's share sheet: photos or one PDF from another app. */
class SafeShareActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        OverlayGuard.harden(this)
        // Any app can send anything here: extras of the wrong kind must not close Vigil, and SafeFiles checks each address.
        val uris: List<Uri> = runCatching { when (intent?.action) {
            Intent.ACTION_SEND -> listOfNotNull(if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java) else @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_STREAM))
            Intent.ACTION_SEND_MULTIPLE -> (if (Build.VERSION.SDK_INT >= 33) intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java) else @Suppress("DEPRECATION") intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)).orEmpty().filterNotNull()
            else -> emptyList()
        } }.getOrDefault(emptyList())
        setContent { VigilTheme { Surface(Modifier.fillMaxSize()) { SafeShareScreen(onBack = { finish() }, received = uris) } } }
    }
}
