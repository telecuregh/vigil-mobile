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

/**
 * Checks every new file saved to Downloads, Documents and WhatsApp/Telegram documents as soon as it finishes saving,
 * and warns only when something is wrong. Needs Android's "All files access" (direct-download build only; Google Play
 * builds use "Share / Open with Vigil" instead).
 */
object DownloadWatcher {
    val recent = MutableStateFlow<List<FileScanner.Verdict>>(emptyList())
    private val observers = ArrayList<FileObserver>()
    private val pool = Executors.newSingleThreadExecutor()
    private val seen = java.util.Collections.synchronizedMap(object : LinkedHashMap<String, Long>(64, 0.75f, true) {
        override fun removeEldestEntry(e: MutableMap.MutableEntry<String, Long>?) = size > 500 })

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

    fun start(ctx: Context) {
        if (!supported() || !hasAccess() || !Prefs.fileWatch) return
        stop()
        val app = ctx.applicationContext
        for (dir in folders()) {
            val obs = object : FileObserver(dir, CLOSE_WRITE or MOVED_TO) {
                override fun onEvent(event: Int, path: String?) {
                    if (path == null || skip(path)) return
                    if (!Licensing.has(Licensing.Feature.FILE_SCAN)) return
                    val f = File(dir, path)
                    pool.execute { CrashReporter.guard("DownloadWatcher") { Thread.sleep(1500); check(app, f, notify = true) } }
                }
            }
            obs.startWatching(); observers += obs
        }
    }
    fun stop() { observers.forEach { runCatching { it.stopWatching() } }; observers.clear() }

    private fun skip(n: String) = n.startsWith(".") || n.endsWith(".part") || n.endsWith(".crdownload") || n.endsWith(".tmp") || n.startsWith(".pending-")

    /** Scan all files in the watched folders changed in the last [days] days. Blocking. */
    fun scanFolders(ctx: Context, days: Int = 30, onProgress: (String) -> Unit = {}): List<FileScanner.Verdict> {
        val since = System.currentTimeMillis() - days * 86_400_000L
        val files = folders().flatMap { d -> d.walkTopDown().maxDepth(3).filter { it.isFile && !skip(it.name) && it.lastModified() >= since && it.length() > 0 }.toList() }
        val out = ArrayList<FileScanner.Verdict>()
        files.take(500).forEachIndexed { i, f -> onProgress("Checking ${i + 1} of ${files.size}: ${f.name}"); check(ctx, f, notify = false)?.let { out += it } }
        return out
    }

    fun check(ctx: Context, f: File, notify: Boolean): FileScanner.Verdict? {
        if (!f.isFile) return null
        val key = f.absolutePath + "|" + f.length() + "|" + f.lastModified()
        if (seen.put(key, System.currentTimeMillis()) != null && notify) return null
        val v = runCatching { FileScanner.scanFile(ctx, f) }.getOrNull() ?: return null
        record(ctx, v.copy(name = f.absolutePath.removePrefix(Environment.getExternalStorageDirectory().absolutePath + "/")), notify)
        return v
    }

    fun record(ctx: Context, v: FileScanner.Verdict, notify: Boolean) {
        recent.value = (listOf(v) + recent.value.filterNot { it.name == v.name && it.sha256 == v.sha256 }).take(50)
        when (v.level) {
            FileScanner.Level.DANGEROUS -> {
                EventLog.add(EventKind.SECURITY, Severity.HIGH, "Dangerous file: ${v.name.substringAfterLast('/')}", v.findings.joinToString("\n") { "• ${it.text}" }, v.sha256, 0.95f, listOf("file"))
                if (notify) Notifier.alert(ctx, "Dangerous file: ${v.name.substringAfterLast('/')}", "${v.findings.first().text} Don't open it. Tap to delete or see details.", Severity.HIGH, route = "filescan")
            }
            FileScanner.Level.SUSPICIOUS -> {
                EventLog.add(EventKind.SECURITY, Severity.MEDIUM, "Check this file: ${v.name.substringAfterLast('/')}", v.findings.joinToString("\n") { "• ${it.text}" }, v.sha256, 0.6f, listOf("file"))
                if (notify) Notifier.alert(ctx, "Be careful with ${v.name.substringAfterLast('/')}", v.findings.first().text, Severity.MEDIUM, route = "filescan")
            }
            FileScanner.Level.CLEAN -> {}
        }
    }
}
