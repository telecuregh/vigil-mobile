package app.vigil.security.safeshare

import android.content.Context
import android.net.Uri
import androidx.core.content.FileProvider
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import app.vigil.security.core.CrashReporter
import java.io.File
import java.util.UUID
import java.util.concurrent.TimeUnit

/** The words are for the screen. */
class CannotUse(message: String) : Exception(message)

/** The app-private folders of "Safe to share": copies being worked on, and finished ones, which another app may still be reading for a while. */
internal object SafeFiles {
    const val KEEP_HOURS = 6L
    private const val MAX_PHOTO = 80L * 1024 * 1024
    private const val MAX_PDF = 150L * 1024 * 1024
    /** Work folders made since Vigil was started. Any other one was left behind by a Vigil that was closed. */
    private val mine: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    private fun root(ctx: Context) = File(ctx.cacheDir, "safe_share")
    fun newWork(ctx: Context) = newWork(root(ctx))
    fun newWork(root: File): File { val id = UUID.randomUUID().toString(); mine += id; return File(root, "work/$id").apply { mkdirs() } }

    /** A copy that passed its check moves, in one step, from the work folder to where other apps may read it. Nothing unchecked is ever there. */
    fun offer(ctx: Context, work: File) = offer(root(ctx), work)
    fun offer(root: File, work: File): File {
        val to = File(root, "out/${work.name}"); to.parentFile?.mkdirs()
        if (!work.renameTo(to)) throw CannotUse("The new copy could not be written. Your phone may be out of space.")
        to.setLastModified(System.currentTimeMillis()) // Its hours count from now.
        return to
    }

    fun sweep(ctx: Context) = sweep(root(ctx), mine, System.currentTimeMillis())
    fun sweep(root: File, live: Set<String>, now: Long) {
        File(root, "work").listFiles()?.forEach { if (it.name !in live) it.deleteRecursively() }
        File(root, "out").listFiles()?.forEach { if (now - it.lastModified() > KEEP_HOURS * 3_600_000L - 60_000L) it.deleteRecursively() }
    }

    fun sweepLater(ctx: Context) {
        runCatching { WorkManager.getInstance(ctx).enqueue(
            OneTimeWorkRequestBuilder<SafeSweepWorker>().setInitialDelay(KEEP_HOURS, TimeUnit.HOURS).build()) }.onFailure { CrashReporter.recordCaught("SafeFiles.sweepLater", it) }
    }

    /** A private copy to work on. The errors never carry the address of the file, which can hold its name. */
    fun take(ctx: Context, uri: Uri, into: File, n: Int, stopped: () -> Boolean): File {
        if (!SafeSource.allowed(uri.scheme, uri.authority, ctx.packageName)) throw CannotUse("ShieldLark can't open a file from there. Save it to your phone first, then choose it again.")
        val file = File(into, "in$n")
        val s = runCatching { ctx.contentResolver.openInputStream(uri) }.getOrNull() ?: throw CannotUse("ShieldLark could not open this file. Save it to your phone first, then choose it again.")
        try {
            s.use { input -> file.outputStream().use { out ->
                val buf = ByteArray(64 * 1024); var total = 0L; var max = MAX_PDF
                while (true) {
                    if (stopped()) throw kotlinx.coroutines.CancellationException()
                    val k = input.read(buf); if (k < 0) break
                    if (total == 0L && k > 0 && !String(buf, 0, minOf(k, 1024), Charsets.ISO_8859_1).contains("%PDF-")) max = MAX_PHOTO
                    total += k
                    if (total > max) throw CannotUse("This file is too large. The limit is ${max / (1024 * 1024)} MB.")
                    out.write(buf, 0, k)
                }
                if (total == 0L) throw CannotUse("This file is empty.")
            } }
        } catch (e: java.io.IOException) { throw CannotUse("ShieldLark could not copy this file. Your phone may be out of space, or the file may still be online only.") }
        catch (e: SecurityException) { throw CannotUse("The app you shared from did not let ShieldLark open this file.") }
        return file
    }

    fun uri(ctx: Context, f: File): Uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.files", f)
}

class SafeSweepWorker(ctx: Context, params: WorkerParameters) : Worker(ctx, params) {
    override fun doWork(): Result { runCatching { SafeFiles.sweep(applicationContext) }; return Result.success() }
}
