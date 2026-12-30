package app.vigil.security.vault.docs

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.pdf.PdfRenderer
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.system.Os
import android.system.OsConstants
import java.io.Closeable
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

/**
 * A PDF shown from memory. Android's PDF reader wants a file it can move around in. From Android 11 that is a memory file
 * (memfd), which has no name in any folder and is gone when it is closed. Android 10 has no such call, so there the system asks
 * this object for each piece it reads (a proxy descriptor), and the pieces come straight from memory. Neither writes to storage.
 * [bytes] belongs to this object from here on and is overwritten.
 */
internal class MemoryPdf(ctx: Context, bytes: ByteArray) : Closeable {
    private val pdf: PdfRenderer
    private var closed = false
    init {
        val fd = descriptor(ctx, bytes)
        pdf = try { PdfRenderer(fd) } catch (e: Exception) { runCatching { fd.close() }; throw e }
    }
    val pages: Int = pdf.pageCount

    /** Null once closed. One page at a time: Android's reader allows no more. */
    @Synchronized fun page(i: Int, width: Int): Bitmap? {
        if (closed) return null
        pdf.openPage(i).use { p ->
            val scale = min(width.toFloat() / p.width, sqrt(MAX_DOTS / (p.width.toFloat() * p.height)))
            val b = Bitmap.createBitmap(max(1, (p.width * scale).toInt()), max(1, (p.height * scale).toInt()), Bitmap.Config.ARGB_8888)
            b.eraseColor(Color.WHITE)
            p.render(b, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
            return b
        }
    }
    @Synchronized override fun close() { if (!closed) { closed = true; runCatching { pdf.close() } } }

    private companion object {
        const val MAX_DOTS = 6_000_000f

        fun descriptor(ctx: Context, bytes: ByteArray): ParcelFileDescriptor {
            if (Build.VERSION.SDK_INT >= 30) try {
                val fd = Os.memfd_create("vigil", OsConstants.MFD_CLOEXEC)
                try {
                    var at = 0
                    while (at < bytes.size) at += Os.write(fd, bytes, at, bytes.size - at)
                    Os.lseek(fd, 0, OsConstants.SEEK_SET)
                    return ParcelFileDescriptor.dup(fd).also { bytes.fill(0) }
                } finally { Os.close(fd) }
            } catch (_: Exception) { }   // no room for it, or not allowed on this phone: the other way needs neither
            val thread = HandlerThread("vigil-pdf").apply { start() }
            return ctx.getSystemService(StorageManager::class.java).openProxyFileDescriptor(ParcelFileDescriptor.MODE_READ_ONLY, object : ProxyFileDescriptorCallback() {
                override fun onGetSize() = bytes.size.toLong()
                override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
                    val n = min(size.toLong(), bytes.size - offset).toInt(); if (n <= 0) return 0
                    System.arraycopy(bytes, offset.toInt(), data, 0, n); return n
                }
                override fun onRelease() { bytes.fill(0); thread.quitSafely() }
            }, Handler(thread.looper))
        }
    }
}
