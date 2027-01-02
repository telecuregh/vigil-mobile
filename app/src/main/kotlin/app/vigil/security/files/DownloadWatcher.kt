package app.vigil.security.files

import app.vigil.security.core.CrashReporter
import app.vigil.security.license.Licensing
import android.content.Context
import android.os.Build
import android.os.Environment
import android.os.FileObserver
import app.vigil.security.BuildConfig
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Checks every new file saved to Downloads, Documents and WhatsApp/Telegram documents as soon as it finishes saving,
 * and warns only when something is wrong. Needs Android's "All files access" (direct-download build only; Google Play
 * builds use "Share / Open with Vigil" instead).
 */
object DownloadWatcher {
    val recent = MutableStateFlow<List<FileScanner.Verdict>>(emptyList())
    private val observers = ArrayList<FileObserver>()
    private val pool = Executors.newSingleThreadScheduledExecutor()
    private val checks = DownloadChecks()
    @Volatile private var session = Any()

    fun supported() = !BuildConfig.PLAY_BUILD && Build.VERSION.SDK_INT >= 30
    fun hasAccess() = Build.VERSION.SDK_INT >= 30 && Environment.isExternalStorageManager()

    fun folders(): List<File> {
        val root = Environment.getExternalStorageDirectory()
        return listOf(
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS),
            File(root, "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents"),
            File(root, "Telegram/Telegram Documents"),
            File(root, "Download/Telegram"),
        ).filter { it.isDirectory }
    }

    @Synchronized
    fun start(ctx: Context) {
        if (!supported() || !hasAccess() || !Prefs.fileWatch) { stop(); return }
        // Returning from the document picker must not cancel queued work or a delayed retry.
        if (observers.isNotEmpty()) return
        val token = session
        val app = ctx.applicationContext
        for (dir in folders()) {
            val obs = object : FileObserver(dir, CLOSE_WRITE or MOVED_TO) {
                override fun onEvent(event: Int, path: String?) {
                    if (path == null || skip(path)) return
                    if (!Licensing.has(Licensing.Feature.FILE_SCAN)) return
                    if ('/' in path || path == "..") return
                    enqueue(app, File(dir, path), token, retry = false)
                }
            }
            obs.startWatching(); observers += obs
        }
    }
    @Synchronized
    fun stop() {
        session = Any()
        observers.forEach { runCatching { it.stopWatching() } }
        observers.clear()
    }

    private fun active(token: Any) = token === session && supported() && Prefs.fileWatch &&
        hasAccess() && Licensing.has(Licensing.Feature.FILE_SCAN)

    private fun enqueue(app: Context, file: File, token: Any, retry: Boolean) {
        pool.schedule({
            CrashReporter.guard("DownloadWatcher") {
                if (active(token) && !java.nio.file.Files.isSymbolicLink(file.toPath())) {
                    val result = checks.stable(file) { FileScanner.scanFile(app, it) }
                    if (result == null) {
                        if (!retry && active(token)) enqueue(app, file, token, retry = true)
                    } else if (active(token) && !checks.duplicate(file.absolutePath, result.sha256,
                            result.level.name, android.os.SystemClock.elapsedRealtime())) {
                        record(app, named(result, file), notify = true)
                    }
                }
            }
        }, if (retry) 1500L else 0L, TimeUnit.MILLISECONDS)
    }

    private fun skip(n: String) = n.startsWith(".") || n.endsWith(".part") || n.endsWith(".crdownload") || n.endsWith(".tmp") || n.startsWith(".pending-")

    data class FolderScan(val total: Int, val attempted: Int, val results: List<FileScanner.Verdict>,
                          val unreadableFolders: Int = 0) {
        val partial = results.count { it.partial }
        val complete = results.size - partial
        val failed = attempted - results.size
        val deferred = total - attempted
        val review = results.filter { it.level != FileScanner.Level.CLEAN || it.weakReport || it.partial }
        val summary get() = "Recent files: $total. Complete: $complete. Partial: $partial. Unreadable or changed: $failed. Deferred: $deferred." +
            (if (unreadableFolders > 0) " Folders unavailable: $unreadableFolders." else "") +
            when {
                review.isNotEmpty() -> " Review below: "+review.size+"."
                total == 0 -> " No eligible files were found."
                complete < total || unreadableFolders > 0 -> " Coverage incomplete."
                else -> " No threats detected by these checks."
            }
    }

    fun scanFolders(ctx: Context, days: Int = 30, onProgress: (String) -> Unit = {}): FolderScan {
        val since = System.currentTimeMillis() - days * 86_400_000L
        var unreadable = 0
        val files = folders().flatMap { d ->
            d.walkTopDown().onFail { _, _ -> unreadable++ }.maxDepth(3)
                .filter { it.isFile && !skip(it.name) && it.lastModified() >= since && it.length() > 0 }.toList()
        }.distinctBy { it.absolutePath }.sortedByDescending { it.lastModified() }
        val batch = files.take(500)
        val out = batch.mapIndexedNotNull { i, f ->
            onProgress("Checking "+(i+1)+" of "+batch.size+": "+f.name)
            runCatching { check(ctx, f, notify = false) }.getOrNull()
        }
        return FolderScan(files.size, batch.size, out, unreadable)
    }

    private fun named(v: FileScanner.Verdict, f: File) =
        v.copy(name = f.absolutePath.removePrefix(Environment.getExternalStorageDirectory().absolutePath + "/"))

    private fun check(ctx: Context, f: File, notify: Boolean): FileScanner.Verdict? {
        val v = checks.stable(f) { FileScanner.scanFile(ctx, it) } ?: return null
        return named(v, f).also { record(ctx, it, notify) }
    }

    fun record(ctx: Context, v: FileScanner.Verdict, notify: Boolean) {
        recent.value = (listOf(v) + recent.value.filterNot { it.name == v.name && it.sha256 == v.sha256 }).take(50)
        when (v.level) {
            FileScanner.Level.DANGEROUS -> {
                EventLog.add(EventKind.SECURITY, Severity.HIGH, "Dangerous file: ${v.name.substringAfterLast('/')}", v.findings.joinToString("\n") { "• ${it.text}" }, v.sha256, 0.95f, listOf("file"))
                if (notify) Notifier.alert(ctx, "Dangerous file: ${v.name.substringAfterLast('/')}", "${v.findings.first().text} Don't open it. Tap for details.", Severity.HIGH, route = "filescan")
            }
            FileScanner.Level.SUSPICIOUS -> {
                EventLog.add(EventKind.SECURITY, Severity.MEDIUM, "Check this file: ${v.name.substringAfterLast('/')}", v.findings.joinToString("\n") { "• ${it.text}" }, v.sha256, 0.6f, listOf("file"))
                if (notify) Notifier.alert(ctx, "Be careful with ${v.name.substringAfterLast('/')}", v.findings.first().text, Severity.MEDIUM, route = "filescan")
            }
            FileScanner.Level.CLEAN -> {}
        }
    }
}
