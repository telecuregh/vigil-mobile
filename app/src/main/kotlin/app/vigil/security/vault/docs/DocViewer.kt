package app.vigil.security.vault.docs

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ZoomIn
import androidx.compose.material.icons.filled.ZoomOut
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.ui.announced
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Shows a picture or a PDF from the vault inside Vigil. It is decrypted in memory only; no file is written and no other app is involved. */
internal object DocViewer {
    private val PICTURES = setOf("jpg", "jpeg", "png", "webp", "gif", "heic", "heif", "bmp")
    fun isPicture(name: String) = name.substringAfterLast('.', "").lowercase() in PICTURES
    fun canShow(name: String) = isPicture(name) || name.endsWith(".pdf", ignoreCase = true)

    private sealed interface Shown { class Picture(val b: Bitmap) : Shown; class Pdf(val p: MemoryPdf) : Shown; class Failed(val why: String) : Shown }
    private val ZOOM = listOf(1f, 1.5f, 2f, 3f)

    private fun open(ctx: android.content.Context, id: String): Shown = try {
        val bytes = VaultStore.readAttachment(id)
        if (bytes.size > 4 && String(bytes, 0, 4, Charsets.ISO_8859_1) == "%PDF") try { Shown.Pdf(MemoryPdf(ctx, bytes)) } catch (_: SecurityException) { bytes.fill(0); Shown.Failed("This PDF has its own password, so ShieldLark can't show it. You can save a copy and open it in a PDF app.") }
        else try { Shown.Picture(DocImages.decode(bytes, 2600)) } finally { bytes.fill(0) }
    } catch (_: OutOfMemoryError) { Shown.Failed(DocImages.NO_MEMORY) } catch (_: Exception) { Shown.Failed("This file could not be shown. It may be damaged.") }

    @Composable
    fun Show(id: String, onClose: () -> Unit) {
        val ctx = LocalContext.current
        var shown by remember(id) { mutableStateOf<Shown?>(null) }
        var zoom by remember(id) { mutableIntStateOf(0) }
        LaunchedEffect(id) {
            var made: Shown? = null
            try { withContext(Dispatchers.IO) { made = open(ctx, id) }; shown = made } finally { if (shown == null) close(made) }
        }
        DisposableEffect(id) { onDispose { close(shown); shown = null } }
        Dialog(onClose, DialogProperties(usePlatformDefaultWidth = false, securePolicy = SecureFlagPolicy.SecureOn)) {
            // A dialog is a window of its own: touches in it must keep the vault open too.
            Surface(Modifier.fillMaxSize().pointerInput(Unit) { awaitPointerEventScope { while (true) { awaitPointerEvent(PointerEventPass.Initial); VaultStore.touch() } } }) {
                Column {
                    Row(Modifier.fillMaxWidth().padding(4.dp), verticalAlignment = Alignment.CenterVertically) {
                        IconButton(onClose) { Icon(Icons.Filled.Close, "Close") }
                        Text(raw(VaultStore.attachmentName(id)), Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        IconButton({ zoom-- }, enabled = zoom > 0) { Icon(Icons.Filled.ZoomOut, "Smaller") }
                        IconButton({ zoom++ }, enabled = zoom < ZOOM.lastIndex) { Icon(Icons.Filled.ZoomIn, "Larger") }
                    }
                    BoxWithConstraints(Modifier.fillMaxSize()) {
                        val wide = maxWidth * ZOOM[zoom]
                        when (val s = shown) {
                            null -> CircularProgressIndicator(Modifier.align(Alignment.Center))
                            is Shown.Failed -> Text(s.why, Modifier.align(Alignment.Center).padding(24.dp).announced())
                            is Shown.Picture -> Box(Modifier.fillMaxSize().horizontalScroll(rememberScrollState())) {
                                LazyColumn(Modifier.width(wide).fillMaxHeight()) { item { if (!s.b.isRecycled) Image(remember(s) { s.b.asImageBitmap() }, tr("The picture"), Modifier.fillMaxWidth(), contentScale = ContentScale.FillWidth) } }
                            }
                            is Shown.Pdf -> Box(Modifier.fillMaxSize().horizontalScroll(rememberScrollState())) {
                                val dots = with(LocalDensity.current) { wide.roundToPx() }.coerceAtMost(2600)
                                LazyColumn(Modifier.width(wide).fillMaxHeight(), verticalArrangement = Arrangement.spacedBy(8.dp)) { items((0 until s.p.pages).toList()) { i -> PdfPage(s.p, i, dots) } }
                            }
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun PdfPage(pdf: MemoryPdf, i: Int, dots: Int) {
        var page by remember(pdf, i) { mutableStateOf<Bitmap?>(null) }
        var failed by remember(pdf, i) { mutableStateOf(false) }
        LaunchedEffect(pdf, i, dots) {
            val next = withContext(Dispatchers.IO) { try { pdf.page(i, dots) } catch (_: Exception) { null } catch (_: OutOfMemoryError) { null } }
            if (next != null) page = next else failed = page == null
        }
        val p = page
        if (p != null) Image(remember(p) { p.asImageBitmap() }, tr("Page ${i + 1} of ${pdf.pages}"), Modifier.fillMaxWidth(), contentScale = ContentScale.FillWidth)
        else Box(Modifier.fillMaxWidth().heightIn(min = 320.dp), contentAlignment = Alignment.Center) { if (failed) Text("Page ${i + 1} could not be shown.") else CircularProgressIndicator() }
    }

    private fun close(s: Shown?) { if (s is Shown.Pdf) s.p.close() }
}
